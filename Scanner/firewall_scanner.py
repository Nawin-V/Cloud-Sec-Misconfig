from azure.identity import DefaultAzureCredential
from azure.mgmt.network import NetworkManagementClient


def scan(subscription_id):

    findings = []

    credential = DefaultAzureCredential()

    client = NetworkManagementClient(
        credential,
        subscription_id
    )

    dangerous_ports = {"22", "3389", "3306"}

    print("\n===== FIREWALL SECURITY SCAN =====\n")

    for nsg in client.network_security_groups.list_all():

        print(f"\nNSG: {nsg.name}")

        if not nsg.security_rules:
            continue

        for rule in nsg.security_rules:

            access = str(rule.access)
            direction = str(rule.direction)

            source = (
                str(rule.source_address_prefix)
                if rule.source_address_prefix
                else ""
            )

            ports = []

            if rule.destination_port_range:
                ports.append(str(rule.destination_port_range))

            if rule.destination_port_ranges:
                ports.extend(
                    [str(p) for p in rule.destination_port_ranges]
                )

            if access != "Allow":
                continue

            if direction != "Inbound":
                continue

            internet_sources = {
                "*",
                "0.0.0.0/0",
                "Internet"
            }

            if source not in internet_sources:
                continue

            for port in ports:

                if port == "22":
                    findings.append((
                        "SSH Port 22 Open To Internet",
                        "HIGH"
                    ))

                elif port == "3389":
                    findings.append((
                        "RDP Port 3389 Open To Internet",
                        "CRITICAL"
                    ))

                elif port == "3306":
                    findings.append((
                        "MySQL Port 3306 Open To Internet",
                        "HIGH"
                    ))

    return findings