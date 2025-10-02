import re
import yaml
from datetime import datetime, timedelta


class SIEMLite:
    def __init__(self, config_file):
        print(f"Loading configuration from: {config_file}")
        with open(config_file, "r") as f:
            self.config = yaml.safe_load(f)

        self.events = []
        self.alerts = []

    def ingest_logs(self):
        print("\n--- Starting Log Ingestion ---")
        for log_cfg in self.config["logs"]:
            log_type = log_cfg["type"]
            log_file = log_cfg["file"]

            print(f"Processing file: {log_file} (Type: {log_type})")
            try:
                with open(log_file, "r") as f:
                    lines = f.readlines()
            except FileNotFoundError:
                print(f"!! Could not find log file: {log_file}")
                continue

            for line in lines:
                event = self._parse_log(log_type, line.strip())
                if event:
                    self.events.append(event)

            print(f"-> Successfully ingested {len(lines)} events from {log_file}.")
        print(f"--- Ingestion Complete. Total events in stream: {len(self.events)} ---")

    def _parse_log(self, log_type, line):
        if log_type == "ssh_auth":
            # Example SSH auth log line
            match = re.search(r"(\w{3}\s+\d+\s[\d:]+)\s.*Failed password.*from ([\d.]+)", line)
            if match:
                return {
                    "timestamp": datetime.now(),  # For testing, use now()
                    "log_type": "ssh_auth",
                    "action": "Failed",
                    "ip": match.group(2),
                }

        elif log_type == "web_access":
            # Example web access log line
            match = re.search(r"(\d+\.\d+\.\d+\.\d+).+\"[A-Z]+\s+([^\s]+)\s+HTTP/\d.\d\"\s+(\d+)", line)
            if match:
                return {
                    "timestamp": datetime.now(),  # For testing, use now()
                    "log_type": "web_access",
                    "ip": match.group(1),
                    "url": match.group(2),
                    "status_code": int(match.group(3)),
                }
        return None

    def purge_events(self):
        retention_days = self.config.get("retention_days", 1)
        print(f"\n--- Starting Event Purge (Retention: {retention_days} day(s)) ---")

        if retention_days == 0:
            print("-> Retention set to 0, keeping ALL events for testing.")
            return

        cutoff = datetime.now() - timedelta(days=retention_days)
        before = len(self.events)
        self.events = [e for e in self.events if e["timestamp"] >= cutoff]
        after = len(self.events)

        print(f"-> Purged {before - after} old events.")
        print(f"--- Purge Complete. Remaining events: {after} ---")

    def correlate_events(self):
        print("\n--- Starting Event Correlation ---")
        for rule in self.config["rules"]:
            name = rule["name"]
            event_filter = rule.get("filter", {})
            threshold = rule.get("threshold", 1)
            window = timedelta(seconds=rule.get("time_window_seconds", 60))

            print(f"| Checking rule: {name}...")
            print(f"|--- Applying Rule: {name} (Filter: {event_filter})")

            relevant_events = [
                e for e in self.events if self._event_matches_filter(e, event_filter)
            ]

            relevant_events.sort(key=lambda x: x["timestamp"])

            for i in range(len(relevant_events)):
                start_time = relevant_events[i]["timestamp"]
                ip = relevant_events[i].get("ip")
                count = 1

                for j in range(i + 1, len(relevant_events)):
                    if (
                        relevant_events[j]["timestamp"] - start_time
                    ) <= window and relevant_events[j].get("ip") == ip:
                        count += 1

                if count >= threshold:
                    alert = {
                        "rule": name,
                        "ip": ip,
                        "count": count,
                        "window_seconds": window.total_seconds(),
                    }
                    self.alerts.append(alert)
                    print(f"ALERT: {alert}")
                    break

        print(f"--- Correlation Complete. Total alerts generated: {len(self.alerts)} ---")

    def _event_matches_filter(self, event, event_filter):
        for k, v in event_filter.items():
            if k not in event:
                return False
            ev_val = event[k]
            # Case-insensitive for strings
            if isinstance(ev_val, str) and isinstance(v, str):
                if ev_val.lower() != v.lower():
                    return False
            else:
                if ev_val != v:
                    return False
        return True


if __name__ == "__main__":
    siem = SIEMLite("config.yaml")
    siem.ingest_logs()
    siem.purge_events()
    siem.correlate_events()

    if siem.alerts:
        print("\nSecurity Alerts:")
        for alert in siem.alerts:
            print(alert)
    else:
        print("\nNo security alerts to generate.")
