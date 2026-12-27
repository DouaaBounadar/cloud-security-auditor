
import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()

session = boto3.Session()
iam = session.client("iam")
sts = session.client("sts")


def test(label, function):
    try:
        result = function()
        print(f"[OK]       {label}")
        return result
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("AccessDenied", "AccessDeniedException",
                    "UnauthorizedOperation"):
            print(f"[REFUSÉ]   {label} : {code}")
        else:
            print(f"[ERREUR]   {label} : {code}")
        return None
    except Exception as e:
        print(f"[ERREUR]   {label} : {e}")
        return None


def collect(method, result_key, **kwargs):
    """Récupère toutes les pages d'une opération IAM."""
    paginator = iam.get_paginator(method)
    results = []
    for page in paginator.paginate(**kwargs):
        results.extend(page.get(result_key, []))
    return results


print("\n========== IDENTITÉ AWS ==========")
identity = test("STS GetCallerIdentity", sts.get_caller_identity)

if identity:
    print("Compte :", identity["Account"])
    print("Identité :", identity["Arn"])

print("\n========== COLLECTE IAM GÉNÉRALE ==========")

users = test(
    "ListUsers",
    lambda: collect("list_users", "Users")
)

groups = test(
    "ListGroups",
    lambda: collect("list_groups", "Groups")
)

roles = test(
    "ListRoles",
    lambda: collect("list_roles", "Roles")
)

test(
    "ListPolicies Local",
    lambda: collect("list_policies", "Policies", Scope="Local")
)

test(
    "GetAccountAuthorizationDetails",
    lambda: iam.get_account_authorization_details(
        MaxItems=1
    )
)

print("\n========== PERMISSIONS DES UTILISATEURS ==========")

if users is not None:
    for user in users:
        name = user["UserName"]
        print(f"\nUtilisateur : {name}")

        attached = test(
            f"ListAttachedUserPolicies ({name})",
            lambda n=name: collect(
                "list_attached_user_policies",
                "AttachedPolicies",
                UserName=n
            )
        )

        inline = test(
            f"ListUserPolicies ({name})",
            lambda n=name: collect(
                "list_user_policies", "PolicyNames", UserName=n
            )
        )

        test(
            f"ListMFADevices ({name})",
            lambda n=name: collect(
                "list_mfa_devices", "MFADevices", UserName=n
            )
        )

        test(
            f"ListAccessKeys ({name})",
            lambda n=name: collect(
                "list_access_keys", "AccessKeyMetadata", UserName=n
            )
        )

        if inline:
            for policy_name in inline:
                test(
                    f"GetUserPolicy ({name}, {policy_name})",
                    lambda n=name, p=policy_name:
                        iam.get_user_policy(UserName=n, PolicyName=p)
                )

        if attached:
            for policy in attached:
                arn = policy["PolicyArn"]
                metadata = test(
                    f"GetPolicy ({arn})",
                    lambda a=arn: iam.get_policy(PolicyArn=a)
                )
                if metadata:
                    version = metadata["Policy"]["DefaultVersionId"]
                    test(
                        f"GetPolicyVersion ({arn})",
                        lambda a=arn, v=version:
                            iam.get_policy_version(
                                PolicyArn=a, VersionId=v
                            )
                    )

print("\n========== PERMISSIONS DES GROUPES ==========")

if groups is not None:
    for group in groups:
        name = group["GroupName"]
        print(f"\nGroupe : {name}")

        attached = test(
            f"ListAttachedGroupPolicies ({name})",
            lambda n=name: collect(
                "list_attached_group_policies",
                "AttachedPolicies",
                GroupName=n
            )
        )

        inline = test(
            f"ListGroupPolicies ({name})",
            lambda n=name: collect(
                "list_group_policies", "PolicyNames", GroupName=n
            )
        )

        if inline:
            for policy_name in inline:
                test(
                    f"GetGroupPolicy ({name}, {policy_name})",
                    lambda n=name, p=policy_name:
                        iam.get_group_policy(GroupName=n, PolicyName=p)
                )

print("\n========== PERMISSIONS DES RÔLES ==========")

if roles is not None:
    for role in roles:
        name = role["RoleName"]
        print(f"\nRôle : {name}")

        attached = test(
            f"ListAttachedRolePolicies ({name})",
            lambda n=name: collect(
                "list_attached_role_policies",
                "AttachedPolicies",
                RoleName=n
            )
        )

        inline = test(
            f"ListRolePolicies ({name})",
            lambda n=name: collect(
                "list_role_policies", "PolicyNames", RoleName=n
            )
        )

        if inline:
            for policy_name in inline:
                test(
                    f"GetRolePolicy ({name}, {policy_name})",
                    lambda n=name, p=policy_name:
                        iam.get_role_policy(RoleName=n, PolicyName=p)
                )

        if attached:
            for policy in attached:
                arn = policy["PolicyArn"]
                metadata = test(
                    f"GetPolicy ({arn})",
                    lambda a=arn: iam.get_policy(PolicyArn=a)
                )
                if metadata:
                    version = metadata["Policy"]["DefaultVersionId"]
                    test(
                        f"GetPolicyVersion ({arn})",
                        lambda a=arn, v=version:
                            iam.get_policy_version(
                                PolicyArn=a, VersionId=v
                            )
                    )

print("\n========== FIN DU DIAGNOSTIC ==========")
