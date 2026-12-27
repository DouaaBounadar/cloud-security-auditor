
import boto3
from dotenv import load_dotenv

load_dotenv()

iam = boto3.client("iam")

# Récupération de toutes les pages
data = {
    "UserDetailList": [],
    "GroupDetailList": [],
    "RoleDetailList": [],
    "Policies": []
}

response = iam.get_account_authorization_details(
    MaxItems=1000
)

while True:
    for key in data:
        data[key].extend(response.get(key, []))

    if not response.get("IsTruncated"):
        break

    response = iam.get_account_authorization_details(
        MaxItems=1000,
        Marker=response["Marker"]
    )

print("\n========== UTILISATEURS ==========")

for user in data["UserDetailList"]:
    print(f"\nUtilisateur : {user['UserName']}")

    print("Groupes :", user.get("GroupList", []))

    print("Politiques attachées :")
    for policy in user.get("AttachedManagedPolicies", []):
        print(" -", policy["PolicyName"])

    print("Politiques inline :")
    for policy in user.get("UserPolicyList", []):
        print(" -", policy["PolicyName"])

    print("Limite de permissions :",
          user.get("PermissionsBoundary"))

print("\n========== GROUPES ==========")

for group in data["GroupDetailList"]:
    print(f"\nGroupe : {group['GroupName']}")

    print("Politiques attachées :")
    for policy in group.get("AttachedManagedPolicies", []):
        print(" -", policy["PolicyName"])

    print("Politiques inline :")
    for policy in group.get("GroupPolicyList", []):
        print(" -", policy["PolicyName"])

print("\n========== RÔLES ==========")

for role in data["RoleDetailList"]:
    print(f"\nRôle : {role['RoleName']}")

    print("Politiques attachées :")
    for policy in role.get("AttachedManagedPolicies", []):
        print(" -", policy["PolicyName"])

    print("Politiques inline :")
    for policy in role.get("RolePolicyList", []):
        print(" -", policy["PolicyName"])

    print("Limite de permissions :",
          role.get("PermissionsBoundary"))

print("\n========== RÉSUMÉ ==========")

print("Utilisateurs :", len(data["UserDetailList"]))
print("Groupes :", len(data["GroupDetailList"]))
print("Rôles :", len(data["RoleDetailList"]))
print("Politiques gérées :", len(data["Policies"]))

print("\nDiagnostic terminé.")
