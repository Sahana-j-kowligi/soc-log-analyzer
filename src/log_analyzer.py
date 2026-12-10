import csv
from collections import Counter
from pathlib import Path

# The CSV file is stored in the data folder at the repository root.
LOG_FILE = Path("data/sample_logs.csv")
THRESHOLD = 5


def main():
    failed_attempts = Counter()

    with LOG_FILE.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            if row["event_type"].strip().upper() == "FAILED":
                failed_attempts[row["source_ip"].strip()] += 1

    print("SOC LOG ANALYZER")
    print("================")
    print(f"Failed login events: {sum(failed_attempts.values())}")
    print(f"Unique source IPs with failures: {len(failed_attempts)}")
    print("\nDetection results:")

    alerts_found = False
    for ip, count in sorted(failed_attempts.items()):
        if count >= THRESHOLD:
            alerts_found = True
            print(f"ALERT: {ip} - {count} failed logins")

    if not alerts_found:
        print("No source IP reached the alert threshold.")

    print("\nNote: An alert is a triage lead, not proof of compromise.")


if __name__ == "__main__":
    main()
