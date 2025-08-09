# logsniper.py
import re
import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from termcolor import colored

# Configuración de expresiones para logs comunes
SSH_FAILED_REGEX = r"Failed password for (invalid user )?(?P<user>\w+) from (?P<ip>[\d\.]+) port"
WEB_UA_SUSPICIOUS = ["sqlmap", "nmap", "nikto", "fuzzer", "crawler", "bot"]

ALERT_THRESHOLD = 10  # Intentos fallidos para disparar alerta
TIME_WINDOW = 120  # segundos

suspicious_activity = defaultdict(list)


def parse_log_line(line):
    ssh_match = re.search(SSH_FAILED_REGEX, line)
    if ssh_match:
        ip = ssh_match.group("ip")
        timestamp = extract_timestamp(line)
        suspicious_activity[ip].append(timestamp)


def extract_timestamp(line):
    try:
        # Formato típico: "Aug  9 21:31:20"
        timestamp_str = " ".join(line.split()[:3])
        timestamp = datetime.strptime(timestamp_str, "%b %d %H:%M:%S")
        # Añadir el año actual para consistencia
        timestamp = timestamp.replace(year=datetime.now().year)
        return timestamp
    except Exception:
        return datetime.now()


def check_alerts():
    alerts = []
    for ip, times in suspicious_activity.items():
        recent = [t for t in times if (datetime.now() - t).total_seconds() <= TIME_WINDOW]
        if len(recent) >= ALERT_THRESHOLD:
            alert = {
                "ip": ip,
                "attempts": len(recent),
                "last_seen": recent[-1].strftime("%Y-%m-%d %H:%M:%S"),
                "firewall_rule": f"sudo ufw deny from {ip}"
            }
            alerts.append(alert)
    return alerts


def print_alerts(alerts):
    for alert in alerts:
        print(colored("\n[!] ALERTA DETECTADA", "red", attrs=["bold"]))
        print(f"IP: {alert['ip']}")
        print(f"Intentos recientes: {alert['attempts']}")
        print(f"Último intento: {alert['last_seen']}")
        print(colored(f"Sugerencia de regla UFW: {alert['firewall_rule']}", "yellow"))


def export_to_json(alerts, out_file):
    with open(out_file, "w") as f:
        json.dump(alerts, f, indent=4)
    print(colored(f"\nExportado a: {out_file}", "green"))


def main():
    parser = argparse.ArgumentParser(description="LogSniper - Analizador de logs SSH/Web para Blue Team")
    parser.add_argument("--file", required=True, help="Ruta al archivo de log")
    parser.add_argument("--json", help="Exportar resultados a archivo JSON")
    args = parser.parse_args()

    try:
        with open(args.file, "r", errors="ignore") as f:
            for line in f:
                parse_log_line(line)
        alerts = check_alerts()
        print_alerts(alerts)

        if args.json:
            export_to_json(alerts, args.json)
    except FileNotFoundError:
        print(colored("Archivo de log no encontrado.", "red"))


if __name__ == "__main__":
    main()
