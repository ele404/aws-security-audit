"""
checks_ec2.py - Regole per i security group EC2. Nessuna chiamata ad AWS.

Riceve i dati nella forma di ec2.describe_security_groups() e restituisce Finding.
"""

from .findings import Finding

# Porte TCP che di solito non dovrebbero mai essere aperte a tutta internet.
SENSITIVE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 2375: "Docker API (no TLS)",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
WEB_PORTS = {80, 443}                       # normali da aprire al mondo: non li segnaliamo
OPEN_SOURCES = {"0.0.0.0/0", "::/0"}        # "tutta internet", IPv4 e IPv6


def _open_sources(rule):
    found = [r.get("CidrIp") for r in rule.get("IpRanges", [])]
    found += [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])]
    return [source for source in found if source in OPEN_SOURCES]


def check_security_group(sg, region):
    """Analizza le regole in ingresso di un security group (un elemento di SecurityGroups)."""
    findings = []
    resource = f"{sg.get('GroupId', '?')} ({sg.get('GroupName', '?')})"

    for rule in sg.get("IpPermissions", []):
        sources = _open_sources(rule)
        if not sources:
            continue
        source_text = ", ".join(sources)
        protocol = rule.get("IpProtocol")

        if protocol == "-1":
            findings.append(Finding(
                "ec2", resource, "CRITICAL", "All traffic open to the internet",
                f"All protocols and ports are allowed from {source_text}.", region,
                "Restrict the security group to the specific ports and sources that need access.",
                "IpProtocol -1"))
            continue
        if protocol not in ("tcp", "udp"):
            continue

        start, end = rule.get("FromPort"), rule.get("ToPort")
        if start is None or end is None:
            continue

        if start == 0 and end == 65535:
            findings.append(Finding(
                "ec2", resource, "CRITICAL", "All ports open to the internet",
                f"{protocol.upper()} 0-65535 is allowed from {source_text}.", region,
                "Open only the ports that need to be reachable.", f"{protocol} 0-65535"))
            continue

        port_text = str(start) if start == end else f"{start}-{end}"
        if protocol == "tcp":
            hits = [f"{port} ({SENSITIVE_PORTS[port]})"
                    for port in sorted(SENSITIVE_PORTS) if start <= port <= end]
            if hits:
                findings.append(Finding(
                    "ec2", resource, "HIGH", "Sensitive port open to the internet",
                    f"TCP {port_text} is allowed from {source_text}. Includes: {', '.join(hits)}.", region,
                    "Reach these services through a VPN or bastion, not from the whole internet.",
                    f"tcp {port_text} from {source_text}"))
                continue
            if set(range(start, end + 1)) <= WEB_PORTS:
                continue

        findings.append(Finding(
            "ec2", resource, "MEDIUM", "Port open to the internet",
            f"{protocol.upper()} {port_text} is allowed from {source_text}.", region,
            "Confirm this port really needs to be open to everyone.", f"{protocol} {port_text}"))

    return findings
