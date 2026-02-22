"""
Generate sample system logs for testing the Risk Assessment Tool
"""
import random
import datetime

SUSPICIOUS_IPS = ["192.168.1.105", "10.0.0.77", "172.16.0.22", "203.0.113.45"]
NORMAL_IPS = ["192.168.1.10", "192.168.1.20", "10.0.0.5", "172.16.0.1"]
USERS = ["admin", "root", "user1", "john.doe", "jane.smith", "guest", "sysadmin"]

def generate_logs(filename="system_logs.csv", num_entries=300):
    logs = []
    base_time = datetime.datetime(2024, 1, 15, 8, 0, 0)

    for i in range(num_entries):
        timestamp = base_time + datetime.timedelta(seconds=random.randint(0, 86400))
        is_suspicious = random.random() < 0.35

        if is_suspicious:
            ip = random.choice(SUSPICIOUS_IPS)
            user = random.choice(["admin", "root", "guest"])
            event_type = random.choices(
                ["FAILED_LOGIN", "UNAUTHORIZED_ACCESS", "FAILED_LOGIN", "FAILED_LOGIN", "PORT_SCAN"],
                weights=[50, 20, 50, 50, 10]
            )[0]
            status = "FAILURE"
        else:
            ip = random.choice(NORMAL_IPS)
            user = random.choice(USERS)
            event_type = random.choices(
                ["SUCCESSFUL_LOGIN", "LOGOUT", "FILE_ACCESS", "SYSTEM_UPDATE"],
                weights=[40, 30, 20, 10]
            )[0]
            status = "SUCCESS"

        logs.append({
            "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": ip,
            "username": user,
            "event_type": event_type,
            "status": status,
            "details": f"User {user} attempted {event_type.lower().replace('_', ' ')} from {ip}"
        })

    logs.sort(key=lambda x: x["timestamp"])

    import csv
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "ip_address", "username", "event_type", "status", "details"])
        writer.writeheader()
        writer.writerows(logs)

    print(f"Generated {num_entries} log entries in '{filename}'")
    return filename

if __name__ == "__main__":
    generate_logs()
