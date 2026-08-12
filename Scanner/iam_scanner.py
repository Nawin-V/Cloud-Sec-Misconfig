from azure.identity import DefaultAzureCredential
from azure.mgmt.authorization import AuthorizationManagementClient


def scan(subscription_id):

    findings = []

    credential = DefaultAzureCredential()

    auth_client = AuthorizationManagementClient(
        credential,
        subscription_id
    )

    print("\n===== IAM SECURITY SCAN =====\n")

    scope = f"/subscriptions/{subscription_id}"

    OWNER_ROLE_ID = (
        "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
    )

    owner_count = 0

    for assignment in auth_client.role_assignments.list_for_scope(scope):

        if OWNER_ROLE_ID.lower() in assignment.role_definition_id.lower():
            owner_count += 1

    print(f"Owner Accounts Found: {owner_count}")

    if owner_count > 2:

        findings.append((
            f"Too Many Owner Accounts ({owner_count})",
            "HIGH"
        ))

    return findings