import asyncio
import socket
from datetime import datetime, timedelta
from typing import Any

import aiohttp
import requests

WAITING_TIME = 32
MALICIOUS_CONFIDENSE_THRESHOLD = 0.25
SUSPICIOUS_CONFIDENSE_THRESHOLD = 0.15
VIRUSTOTAL_RESET_TIME = 3
# Grace period added after the hour boundary before retrying a quota-rejected submit, so a
# small clock difference against VirusTotal's side cannot land the retry just *before* the
# reset -- which would be rejected again and cost another full hour. Set to 0 to retry
# exactly on the hour.
VIRUSTOTAL_HOURLY_RESET_GRACE = 30

TotalVotes = dict[str, int]
Report = dict[str, dict[str, Any]]


def seconds_until_next_hour() -> float:
    """Seconds to wait for VirusTotal's hourly quota to refill.

    VirusTotal enforces an hourly quota alongside the daily one, and the hourly allowance
    refills on the hour. A submit rejected with QuotaExceededError has almost certainly hit
    the hourly cap, not the daily one -- the daily case is handled separately by
    runfetch.quota_worker, which cancels every task once the daily allowance is gone.

    Returns:
        Seconds until the top of the next clock hour, plus
        VIRUSTOTAL_HOURLY_RESET_GRACE.

    """
    now = datetime.now().astimezone()
    next_hour = (now + timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
    return (next_hour - now).total_seconds() + VIRUSTOTAL_HOURLY_RESET_GRACE


def wait_for_connection() -> bool:
    while True:
        try:
            # Attempt to connect to a well-known host (Google's public DNS)
            socket.create_connection(("8.8.8.8", 53), timeout=5)
        except TimeoutError:
            pass
        else:
            return True


def info_print(text: str) -> None:
    timezone = datetime.now().astimezone().tzinfo
    print(f"{datetime.now(tz=timezone).time()} | {text}", flush=True)


async def check_vt_quota(session: aiohttp.ClientSession, apikey: str) -> dict[str, Any]:
    headers = {"x-apikey": apikey, "accept": "application/json"}

    quota_url = "https://www.virustotal.com/api/v3/users/" + apikey + "/overall_quotas"
    quota_resp = {}
    try:
        async with session.get(quota_url, headers=headers) as resp:
            quota_resp = await resp.json()
            daily = quota_resp["data"]["api_requests_daily"]
            hourly = quota_resp["data"]["api_requests_hourly"]
            return {"api_requests_daily": daily, "api_requests_hourly": hourly}
    except Exception as e:
        info_print(f"Error while retrieving quota {e} \n {quota_resp}")
        if quota_resp.get("error", {}).get("code", "") == "QuotaExceededError":
            return {
                "api_requests_daily": {"user": {"allowed": 500, "used": 500}},
                "api_requests_hourly": {"user": {"allowed": 500, "used": 500}},
            }

        return {
            "api_requests_daily": {"user": {"allowed": 500, "used": None}},
            "api_requests_hourly": {"user": {"allowed": 500, "used": None}},
        }


async def vt_submit_ip_scan(session: aiohttp.ClientSession, search_term: str, apikey: str) -> str | None:
    # Kicks off a VirusTotal rescan without waiting for the analysis to complete.
    ip, _ = search_term.split(":")
    testing = ""
    try:
        headers = {
            "accept": "application/json",
            "x-apikey": apikey,
            "content-type": "application/x-www-form-urlencoded",
        }
        async with session.post(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}/analyse",
            headers=headers,
        ) as resp:
            testing = await resp.text()
            data = await resp.json()
            return data["data"]["id"]
    except Exception as e:
        if testing.find("Too Many Requests") != -1:
            info_print("VirusTotal too many requests")
            await asyncio.sleep(2 * WAITING_TIME)
            return await vt_submit_ip_scan(session, search_term, apikey)
        if testing.find("QuotaExceededError") != -1:
            # Hourly quota: it refills on the hour, so sleep out the rest of this hour and
            # retry rather than losing the IP's VirusTotal scan. The daily quota is handled
            # elsewhere (runfetch.quota_worker cancels everything), so this cannot spin.
            wait = seconds_until_next_hour()
            info_print(
                f"VirusTotal quota exceeded ({search_term}); waiting {wait / 60:.1f} min for the hourly quota to reset",
            )
            await asyncio.sleep(wait)
            return await vt_submit_ip_scan(session, search_term, apikey)
        if f"{e}".startswith("Cannot connect to host"):
            info_print("Lost connection")
            wait_for_connection()
            info_print("Connection restored")
            await asyncio.sleep(WAITING_TIME)
            return await vt_submit_ip_scan(session, search_term, apikey)
        info_print(f"\nAn error occurred for vt_url {search_term}: \n{e} \n{testing}")
        return None


async def vt_get_ip_analysis(session: aiohttp.ClientSession, analysis_id: str, apikey: str) -> dict[str, Any] | None:
    request_num = 0
    report_after = 5
    response = {"attributes": {"status": "not_completed"}}
    try:
        headers = {"accept": "application/json", "x-apikey": apikey}
        while response["attributes"]["status"] != "completed":
            res_status = response["attributes"]["status"]
            if res_status == "unspecified":
                return response  # Panic return
            if res_status == "queued":
                info_print(f"{' ' * 30}| VT queued. Waiting for {10 * WAITING_TIME} seconds before retrying...")
                await asyncio.sleep(10 * WAITING_TIME)
            elif res_status == "in-progress":
                info_print(f"{' ' * 30}| VT in-progress. Waiting for {2 * WAITING_TIME} seconds before retrying...")
                await asyncio.sleep(2 * WAITING_TIME)
            else:
                info_print(f"{' ' * 30}| VT {res_status}. Waiting for {WAITING_TIME} seconds before retrying...")
                await asyncio.sleep(WAITING_TIME)
            async with session.get(
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers=headers,
            ) as resp:
                data = await resp.json()
                response = data.get("data", data)
            request_num += 1
            if response.get("error", {}).get("code", "") == "QuotaExceededError":
                # Polling counts against the same hourly quota as submitting. Sleep out the
                # hour and poll again instead of dropping an analysis we already paid for.
                wait = seconds_until_next_hour()
                info_print(
                    f"{' ' * 30}| VT quota exceeded ({analysis_id}); waiting {wait / 60:.1f} min for the hourly quota to reset",
                )
                await asyncio.sleep(wait)
                response = {"attributes": {"status": "not_completed"}}
        if request_num > report_after:
            info_print(f"{' ' * 60}| VT tries {request_num} requests.")
    except Exception as e:
        info_print(f"\nAn error occurred for vt_id {analysis_id}: {e}\n{response}")
    else:
        return response
    return None


async def process_vt_report(
    vt_response: dict[str, Any], total_votes: TotalVotes, report: Report
) -> tuple[TotalVotes, Report]:
    try:
        report.update(vt_response["attributes"]["results"])
        for key, value in vt_response["attributes"]["stats"].items():
            total_votes[key] = total_votes.get(key, 0) + value
    except Exception as e:
        info_print(f"\nAn error occurred while processing VirusTotal report: {e}\n{vt_response}")
    return total_votes, report


async def ai_get_url_report(session: aiohttp.ClientSession, search_term: str, apikey: str) -> dict[str, Any]:
    url, _ = search_term.split(":")
    testing = ""
    try:
        querystring = {"ipAddress": url, "maxAgeInDays": "30"}
        headers = {"Accept": "application/json", "Key": apikey}
        async with session.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers=headers,
            params=querystring,
        ) as resp:
            testing = await resp.text()
            return (await resp.json())["data"]
    except Exception as e:
        info_print(f"\nAn error occurred for ai_url {search_term}: \n{e} \n{testing}")
        return {}


async def process_ai_report(
    ai_response: dict[str, Any],
    total_votes: TotalVotes,
    report: Report,
) -> tuple[TotalVotes, Report]:
    try:
        if ai_response["abuseConfidenceScore"] > MALICIOUS_CONFIDENSE_THRESHOLD * 100:
            report["AbuseIPDB"] = {"category": "malicious"}
            total_votes["malicious"] = total_votes.get("malicious", 0) + 1
        elif ai_response["abuseConfidenceScore"] > SUSPICIOUS_CONFIDENSE_THRESHOLD * 100:
            report["AbuseIPDB"] = {"category": "suspicious"}
            total_votes["suspicious"] = total_votes.get("suspicious", 0) + 1
        else:
            report["AbuseIPDB"] = {"category": "harmless"}
            total_votes["harmless"] = total_votes.get("harmless", 0) + 1
    except Exception as e:
        info_print(f"\nAn error occurred while processing AbuseIPDB report: {e}\n{ai_response}")
    return total_votes, report


async def cs_get_url_report(
    session: aiohttp.ClientSession,
    search_term: str,
    _apikey: str,
    secret: str,
) -> dict[str, Any]:
    url, _ = search_term.split(":")
    testing = ""
    try:
        headers = {
            # "X-Organization-ID": apikey,
            "Accept": "application/json",
            "authorization": f"Bearer {secret}",
        }
        async with session.get(
            f"https://api.platform.censys.io/v3/global/asset/host/{url}",
            headers=headers,
        ) as resp:
            testing = await resp.text()
            return await resp.json()
    except Exception as e:
        if "insufficient balance" in f"{e}":
            info_print(f"Censys quota exceeded ({search_term})")
        else:
            info_print(f"\nAn error occurred for cs_url {search_term}: \n{e} \n{testing}")
        return {}


async def process_cs_report(
    cs_response: dict[str, Any], total_votes: TotalVotes, report: Report
) -> tuple[TotalVotes, Report]:
    try:
        if "labels" in cs_response["result"]["resource"]:
            for label in cs_response["result"]["resource"]["labels"]:
                if "c2" in label["value"] or "c2" in label:
                    info_print("Censys found c2 label. Houray!")
                    report["Censys"] = {"category": "malicious"}
                    total_votes["malicious"] = total_votes.get("malicious", 0) + 1
                    total_votes["harmless"] = total_votes.get("harmless", 0) - 1
                    return total_votes, report
        if "services" in cs_response["result"]:
            for service in cs_response["result"]["services"]:
                for label in service["labels"]:
                    if "c2" in label["value"] or "c2" in label:
                        info_print("Censys found c2 label. Houray!")
                        report["Censys"] = {"category": "malicious"}
                        total_votes["malicious"] = total_votes.get("malicious", 0) + 1
                        total_votes["harmless"] = total_votes.get("harmless", 0) - 1
                        return total_votes, report
        report["Censys"] = {"category": "harmless"}
        total_votes["harmless"] = total_votes.get("harmless", 0) + 1
    except Exception as e:
        info_print(f"\nAn error occurred while processing Censys report: {e}\n{cs_response}")
    return total_votes, report


async def tf_search_ioc(session: aiohttp.ClientSession, search_term: str, apikey: str) -> dict[str, Any]:
    testing = ""
    try:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Auth-Key": apikey,
        }
        payload = {
            "query": "search_ioc",
            "search_term": search_term,
            "exact_match": "true",
        }
        async with session.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers=headers,
            json=payload,
        ) as resp:
            testing = await resp.text()
            return await resp.json()
    except Exception as e:
        info_print(f"\nAn error occurred for tf_search {search_term}: \n{e} \n{testing}")
        return {}


async def process_tf_report(
    tf_response: dict[str, Any], total_votes: TotalVotes, report: Report
) -> tuple[TotalVotes, Report]:
    try:
        status = tf_response["query_status"]
        if status == "ok":
            report["ThreatFox"] = {"category": "malicious"}
            total_votes["malicious"] = total_votes.get("malicious", 0) + 1
        elif status == "no_result":
            report["ThreatFox"] = {"category": "harmless"}
            total_votes["harmless"] = total_votes.get("harmless", 0) + 1
        else:
            # An API error (e.g. "unknown_auth_key") says nothing about the IP: record no verdict.
            info_print(f"ThreatFox returned no verdict: {status}")
    except Exception as e:
        info_print(f"\nAn error occurred while processing ThreatFox report: {e}\n{tf_response}")
    return total_votes, report


def fetch_cinsscore() -> list[str]:
    url = "https://cinsscore.com/list/ci-badguys.txt"
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()  # Raise an exception if the request failed

        # Use regex to extract all valid IPv4 addresses
        return response.text.splitlines()
    except requests.RequestException as e:
        info_print(f"Error fetching IPs: {e}")
        return []


async def process_cb_report(cb_responce: int, total_votes: TotalVotes, report: Report) -> tuple[TotalVotes, Report]:
    if cb_responce:
        report["Cinsscore"] = {"category": "malicious"}
        total_votes["malicious"] = total_votes.get("malicious", 0) + 1
    else:
        report["Cinsscore"] = {"category": "harmless"}
        total_votes["harmless"] = total_votes.get("harmless", 0) + 1
    return total_votes, report


def fetch_openphish() -> tuple[list[str], int]:
    url = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    missed = 0
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()  # Raise an exception if the request failed

        # Split the response text into lines (each line is a URL)
        urls = response.text.splitlines()

        ips = []
        for hostname in urls:
            domain = hostname.split("//")[-1].split("/")[0]
            try:
                ip = socket.gethostbyname_ex(domain)[2]
                ips.extend(ip)
            except Exception:
                missed += 1
    except requests.RequestException as e:
        info_print(f"Error fetching URLs: {e}")
        return [], missed
    else:
        return ips, missed


async def process_op_report(op_response: int, total_votes: TotalVotes, report: Report) -> tuple[TotalVotes, Report]:
    if op_response:
        report["OpenPhish_pub"] = {"category": "malicious"}
        total_votes["malicious"] = total_votes.get("malicious", 0) + 1
    else:
        report["OpenPhish_pub"] = {"category": "harmless"}
        total_votes["harmless"] = total_votes.get("harmless", 0) + 1
    return total_votes, report


async def fetch_silentpush(session: aiohttp.ClientSession, search_term: str, apikey: str) -> dict[str, Any]:
    url, _ = search_term.split(":")
    testing = ""
    try:
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {apikey}",
        }
        async with session.get(
            f"https://api.silentpush.com/api/v1/merge-api/explore/ipv4/riskscore/{url}",
            headers=headers,
        ) as resp:
            testing = await resp.text()
            return await resp.json()
    except Exception as e:
        info_print(f"\nAn error occurred for silentpush {search_term}: \n{e} \n{testing}")
        return {}


async def process_sp_report(
    sp_response: dict[str, Any], total_votes: TotalVotes, report: Report
) -> tuple[TotalVotes, Report]:
    try:
        if sp_response.get("risk_score", 0) > MALICIOUS_CONFIDENSE_THRESHOLD * 100:
            report["SilentPush"] = {"category": "malicious"}
            total_votes["malicious"] = total_votes.get("malicious", 0) + 1
        elif sp_response.get("risk_score", 0) > SUSPICIOUS_CONFIDENSE_THRESHOLD * 100:
            report["SilentPush"] = {"category": "suspicious"}
            total_votes["suspicious"] = total_votes.get("suspicious", 0) + 1
        else:
            report["SilentPush"] = {"category": "harmless"}
            total_votes["harmless"] = total_votes.get("harmless", 0) + 1
    except Exception as e:
        info_print(f"\nAn error occurred while processing SilentPush report: {e}\n{sp_response}")
    return total_votes, report
