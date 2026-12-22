"""Project defaults and service-name mapping."""

DEFAULT_PORTS = [
    21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
    1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
]

SERVICE_NAMES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
    123: "NTP", 135: "MS-RPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP Submission", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1433: "Microsoft SQL Server",
    1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis",
    8080: "HTTP Alternate", 8443: "HTTPS Alternate",
    9200: "Elasticsearch", 27017: "MongoDB",
}

DEFAULT_TIMEOUT = 2.0
DEFAULT_WORKERS = 10
MAX_WORKERS = 20
MAX_PORTS_PER_RUN = 1024
MAX_SUBDOMAINS = 500
USER_AGENT = "NetRecon/1.0 (+authorized-recon)"
