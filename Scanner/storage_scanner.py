from azure.identity import DefaultAzureCredential
from azure.mgmt.storage import StorageManagementClient


def scan(subscription_id):

    findings = []

    credential = DefaultAzureCredential()

    storage_client = StorageManagementClient(
        credential,
        subscription_id
    )

    print("\n===== STORAGE SECURITY SCAN =====\n")

    for account in storage_client.storage_accounts.list():

        print(f"Storage Account: {account.name}")

        try:

            properties = storage_client.storage_accounts.get_properties(
                account.id.split("/")[4],
                account.name
            )

            if getattr(properties, "allow_blob_public_access", False):

                findings.append((
                    f"Public Blob Access Enabled ({account.name})",
                    "HIGH"
                ))

        except Exception as e:

            print(
                f"Error checking storage account "
                f"{account.name}: {e}"
            )

    return findings