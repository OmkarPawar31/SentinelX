from __future__ import annotations

import argparse
import json
import random
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


@dataclass
class Label:
    scenario_id: str
    scenario_type: str
    start: str
    end: str
    entities: dict[str, Any]
    expected_rule_ids: list[str]


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _linux_line(ts: datetime, host: str, proc: str, msg: str) -> str:
    # Syslog format (no year)
    return f"{ts.strftime('%b %d %H:%M:%S')} {host} {proc}: {msg}"


def _win_event(
    *,
    ts: datetime,
    host: str,
    event_id: int,
    channel: str,
    event_data: dict[str, Any],
) -> dict[str, Any]:
    return {
        "EventID": event_id,
        "Channel": channel,
        "Computer": host,
        "TimeCreated": _iso(ts),
        "EventData": event_data,
    }


def generate(seed: int, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    base = datetime(2026, 1, 15, 9, 0, 0, tzinfo=UTC)
    host_linux = "linux-host-01"
    host_win = "win-host-01"
    benign_users = ["alice", "bob", "carol", "dave"]
    benign_ips = ["10.0.0.10", "10.0.0.11", "10.0.0.12"]
    rng.shuffle(benign_ips)
    attacker_ip = f"203.0.113.{rng.randint(10, 90)}"
    spray_ip = f"203.0.113.{rng.randint(100, 200)}"
    benign_linux_count = 40 + rng.randrange(0, 21)
    benign_windows_count = 20 + rng.randrange(0, 11)
    brute_failures = rng.randint(8, 12)
    chain_failures = rng.randint(8, 12)

    def slot(hours: int) -> datetime:
        # Each scenario keeps its own hour slot; a small seeded jitter makes the
        # held-out seed genuinely different while keeping scenarios separated
        # by far more than the 30 minute correlation window.
        return base + timedelta(hours=hours, minutes=rng.randrange(0, 5))

    linux_events: list[str] = []
    windows_events: list[dict[str, Any]] = []
    labels: list[Label] = []

    # Benign background (linux auth)
    t = base
    for i in range(benign_linux_count):
        u = benign_users[i % len(benign_users)]
        ip = benign_ips[i % len(benign_ips)]
        msg = f"Accepted password for {u} from {ip} port {2200 + i} ssh2"
        linux_events.append(_linux_line(t, host_linux, f"sshd[{1000 + i}]", msg))
        t += timedelta(minutes=5)

    # Benign background (windows)
    t = base + timedelta(minutes=1)
    for i in range(benign_windows_count):
        u = benign_users[i % len(benign_users)]
        windows_events.append(
            _win_event(
                ts=t,
                host=host_win,
                event_id=4624,
                channel="Security",
                event_data={
                    "TargetUserName": u,
                    "IpAddress": benign_ips[i % len(benign_ips)],
                    "LogonType": "2",
                },
            )
        )
        t += timedelta(minutes=10)

    # Scenario 1: brute force (SX-001) - N failures same user/ip within 5 min
    t = slot(1)
    start = t
    for i in range(brute_failures):
        msg = (
            f"Failed password for invalid user admin from {attacker_ip} "
            f"port {40000 + i} ssh2"
        )
        linux_events.append(_linux_line(t, host_linux, f"sshd[{2000 + i}]", msg))
        t += timedelta(seconds=20)
    labels.append(
        Label(
            scenario_id=f"bf-{seed}",
            scenario_type="brute_force",
            start=_iso(start),
            end=_iso(t),
            entities={"source_ip": attacker_ip, "user": "admin", "hostname": host_linux},
            expected_rule_ids=["SX-001"],
        )
    )

    # Scenario 2: password spraying (SX-002) - 6 distinct users from one IP in 10 min
    t = slot(2)
    start = t
    spray_users = ["alice", "bob", "carol", "dave", "erin", "frank"]
    for i, u in enumerate(spray_users):
        msg = f"Failed password for invalid user {u} from {spray_ip} port {41000 + i} ssh2"
        linux_events.append(_linux_line(t, host_linux, f"sshd[{3000 + i}]", msg))
        t += timedelta(seconds=45)
    labels.append(
        Label(
            scenario_id=f"spray-{seed}",
            scenario_type="password_spraying",
            start=_iso(start),
            end=_iso(t),
            entities={"source_ip": spray_ip, "hostname": host_linux},
            expected_rule_ids=["SX-002"],
        )
    )

    # Scenario 3: success after failures (SX-003 optional) - 5 fails then success same user/ip
    t = slot(3)
    start = t
    for i in range(5):
        msg = f"Failed password for alice from {attacker_ip} port {42000 + i} ssh2"
        linux_events.append(_linux_line(t, host_linux, f"sshd[{3200 + i}]", msg))
        t += timedelta(seconds=30)
    msg = f"Accepted password for alice from {attacker_ip} port 42010 ssh2"
    linux_events.append(_linux_line(t, host_linux, "sshd[3210]", msg))
    t += timedelta(seconds=10)
    labels.append(
        Label(
            scenario_id=f"saf-{seed}",
            scenario_type="success_after_failures",
            start=_iso(start),
            end=_iso(t),
            entities={"source_ip": attacker_ip, "user": "alice", "hostname": host_linux},
            expected_rule_ids=["SX-003"],
        )
    )

    # Scenario 4: privileged group add (SX-004)
    t = slot(4)
    start = t
    linux_events.append(
        _linux_line(t, host_linux, "usermod[4000]", "add 'mallory' to group 'sudo'")
    )
    t += timedelta(seconds=1)
    labels.append(
        Label(
            scenario_id=f"grp-{seed}",
            scenario_type="privileged_group_add",
            start=_iso(start),
            end=_iso(t),
            entities={"target_user": "mallory", "hostname": host_linux},
            expected_rule_ids=["SX-004"],
        )
    )

    # Scenario 5: encoded PowerShell (SX-006)
    t = slot(5)
    start = t
    windows_events.append(
        _win_event(
            ts=t,
            host=host_win,
            event_id=1,
            channel="Microsoft-Windows-Sysmon/Operational",
            event_data={
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                "ParentImage": r"C:\Windows\explorer.exe",
                "User": "alice",
            },
        )
    )
    t += timedelta(seconds=1)
    labels.append(
        Label(
            scenario_id=f"ps-{seed}",
            scenario_type="encoded_powershell",
            start=_iso(start),
            end=_iso(t),
            entities={"user": "alice", "hostname": host_win},
            expected_rule_ids=["SX-006"],
        )
    )

    # Scenario 6: new local account (SX-009)
    t = slot(6)
    start = t
    windows_events.append(
        _win_event(
            ts=t,
            host=host_win,
            event_id=4720,
            channel="Security",
            event_data={"TargetUserName": "backdoor", "SubjectUserName": "Administrator"},
        )
    )
    t += timedelta(seconds=1)
    labels.append(
        Label(
            scenario_id=f"acct-{seed}",
            scenario_type="new_local_account",
            start=_iso(start),
            end=_iso(t),
            entities={"target_user": "backdoor", "hostname": host_win},
            expected_rule_ids=["SX-009"],
        )
    )

    # Scenario 7: log cleared (SX-010)
    t = slot(7)
    start = t
    windows_events.append(
        _win_event(
            ts=t,
            host=host_win,
            event_id=1102,
            channel="Security",
            event_data={"SubjectUserName": "Administrator"},
        )
    )
    t += timedelta(seconds=1)
    labels.append(
        Label(
            scenario_id=f"clr-{seed}",
            scenario_type="log_cleared",
            start=_iso(start),
            end=_iso(t),
            entities={"user": "Administrator", "hostname": host_win},
            expected_rule_ids=["SX-010"],
        )
    )

    # Scenario 8: multi-stage chain (spray -> success -> powershell -> account created)
    t = slot(8)
    start = t
    chain_ip = f"198.51.100.{rng.randint(10, 90)}"
    chain_user = "svcadmin"
    for i in range(chain_failures):
        msg = f"Failed password for {chain_user} from {chain_ip} port {43000 + i} ssh2"
        linux_events.append(_linux_line(t, host_linux, f"sshd[{5000 + i}]", msg))
        t += timedelta(seconds=20)
    msg = f"Accepted password for {chain_user} from {chain_ip} port 43010 ssh2"
    linux_events.append(_linux_line(t, host_linux, "sshd[5010]", msg))
    t += timedelta(minutes=1)
    windows_events.append(
        _win_event(
            ts=t,
            host=host_win,
            event_id=1,
            channel="Microsoft-Windows-Sysmon/Operational",
            event_data={
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA",
                "ParentImage": r"C:\Windows\explorer.exe",
                "User": chain_user,
            },
        )
    )
    t += timedelta(minutes=1)
    windows_events.append(
        _win_event(
            ts=t,
            host=host_win,
            event_id=4720,
            channel="Security",
            event_data={"TargetUserName": "persist1", "SubjectUserName": chain_user},
        )
    )
    t += timedelta(seconds=1)
    labels.append(
        Label(
            scenario_id=f"chain-{seed}",
            scenario_type="multi_stage_chain",
            start=_iso(start),
            end=_iso(t),
            entities={"source_ip": chain_ip, "user": chain_user},
            expected_rule_ids=["SX-001", "SX-003", "SX-006", "SX-009"],
        )
    )

    # Emit events chronologically so replay tools and event-time detection see
    # them in order. Sorting is stable, so equal timestamps stay deterministic.
    linux_events.sort(
        key=lambda line: datetime.strptime(
            f"{base.year} {line[:15]}", "%Y %b %d %H:%M:%S"
        )
    )
    windows_events.sort(key=lambda event: str(event["TimeCreated"]))

    linux_path = out_dir / f"linux_auth_seed{seed}.log"
    win_path = out_dir / f"windows_seed{seed}.jsonl"
    labels_path = out_dir / f"labels_seed{seed}.json"
    manifest_path = out_dir / f"manifest_seed{seed}.json"

    linux_path.write_text("\n".join(linux_events) + "\n", encoding="utf-8")
    win_lines = [json.dumps(e, ensure_ascii=False) for e in windows_events]
    win_path.write_text("\n".join(win_lines) + "\n", encoding="utf-8")
    labels_path.write_text(
        json.dumps([asdict(label) for label in labels], indent=2), encoding="utf-8"
    )

    manifest = {
        "seed": seed,
        "dataset_id": f"synthetic-seed-{seed}",
        "linux_events": len(linux_events),
        "windows_events": len(windows_events),
        "labels": len(labels),
        "files": {
            "linux": linux_path.name,
            "windows": win_path.name,
            "labels": labels_path.name,
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--out", default="datasets/generated")
    args = ap.parse_args()
    manifest = generate(args.seed, Path(args.out))
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
