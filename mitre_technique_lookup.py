"""
MITRE ATT&CK Technique Lookup - Quick reference for common techniques.
"""

import argparse
import json
from typing import Dict, List, Optional


TECHNIQUES: List[Dict[str, str]] = [
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Execute commands or scripts through interpreters",
    },
    {
        "id": "T1047",
        "name": "Windows Management Instrumentation",
        "tactic": "Execution",
        "description": "Abuse WMI to execute commands or query information",
    },
    {
        "id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic": "Persistence",
        "description": "Use scheduled tasks or jobs to run code",
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Persistence",
        "description": "Use legitimate credentials to access systems",
    },
    {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Dump credentials from operating system components",
    },
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Attempt to guess credentials through repeated attempts",
    },
    {
        "id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Hide or obfuscate code and data",
    },
    {
        "id": "T1036",
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "description": "Impersonate legitimate files, names, or locations",
    },
    {
        "id": "T1218",
        "name": "Signed Binary Proxy Execution",
        "tactic": "Defense Evasion",
        "description": "Abuse signed binaries to proxy malicious execution",
    },
    {
        "id": "T1055",
        "name": "Process Injection",
        "tactic": "Defense Evasion",
        "description": "Inject code into running processes",
    },
    {
        "id": "T1082",
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "description": "Gather OS and system details",
    },
    {
        "id": "T1040",
        "name": "Network Sniffing",
        "tactic": "Discovery",
        "description": "Capture network traffic for discovery or credential theft",
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Use common protocols for C2 communications",
    },
    {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Transfer tools or payloads from an external system",
    },
    {
        "id": "T1090",
        "name": "Proxy",
        "tactic": "Command and Control",
        "description": "Use proxies to redirect or relay network traffic",
    },
    {
        "id": "T1102",
        "name": "Web Service",
        "tactic": "Command and Control",
        "description": "Use web services for C2 communications",
    },
    {
        "id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "description": "Deliver malicious content via email or messaging",
    },
    {
        "id": "T1204",
        "name": "User Execution",
        "tactic": "Execution",
        "description": "Rely on user interaction to execute payloads",
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Exfiltrate data over existing C2 channels",
    },
    {
        "id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "description": "Exfiltrate data via non-C2 protocols",
    },
]


def matches_query(row: Dict[str, str], query: str) -> bool:
    query_lower = query.lower()
    return (
        query_lower in row["id"].lower()
        or query_lower in row["name"].lower()
        or query_lower in row["tactic"].lower()
        or query_lower in row["description"].lower()
    )


def filter_rows(
    rows: List[Dict[str, str]],
    technique_id: Optional[str],
    name: Optional[str],
    tactic: Optional[str],
    query: Optional[str],
) -> List[Dict[str, str]]:
    filtered = rows
    if technique_id:
        technique_id_lower = technique_id.lower()
        filtered = [row for row in filtered if technique_id_lower in row["id"].lower()]
    if name:
        name_lower = name.lower()
        filtered = [row for row in filtered if name_lower in row["name"].lower()]
    if tactic:
        tactic_lower = tactic.lower()
        filtered = [row for row in filtered if tactic_lower in row["tactic"].lower()]
    if query:
        filtered = [row for row in filtered if matches_query(row, query)]
    return filtered


def print_table(rows: List[Dict[str, str]], quiet: bool = False) -> None:
    if not quiet:
        print("=" * 68)
        print("       MITRE ATT&CK TECHNIQUE LOOKUP")
        print("=" * 68)

    if not rows:
        print("No matches found.")
        if not quiet:
            print("\nMore tools: https://entrytocyber.com")
            print("=" * 68)
        return

    header = f"{'ID':<8} {'Technique':<34} {'Tactic':<18} Description"
    print(header)
    print("-" * len(header))
    for row in rows:
        line = (
            f"{row['id']:<8} {row['name']:<34} {row['tactic']:<18} {row['description']}"
        )
        print(line)

    if not quiet:
        print("\nMore tools: https://entrytocyber.com")
        print("=" * 68)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="MITRE ATT&CK Technique Lookup - Find common techniques by ID or name."
    )
    parser.add_argument("query", nargs="?", help="Search by ID, name, tactic, or keyword")
    parser.add_argument("-i", "--id", dest="technique_id", help="Technique ID (e.g., T1059)")
    parser.add_argument("-n", "--name", help="Technique name (e.g., phishing)")
    parser.add_argument("-t", "--tactic", help="Tactic name (e.g., persistence)")
    parser.add_argument("--list", action="store_true", help="List all techniques")
    parser.add_argument("-j", "--json", action="store_true", help="Output JSON")
    parser.add_argument("-q", "--quiet", action="store_true", help="Output rows only")

    args = parser.parse_args()

    if args.list:
        rows = TECHNIQUES
    else:
        rows = filter_rows(
            TECHNIQUES,
            args.technique_id,
            args.name,
            args.tactic,
            args.query,
        )

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print_table(rows, quiet=args.quiet)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
