"""Auditoria de exposição pública de buckets S3.

Classificação por bucket:
  PUBLICO  - a política do bucket é pública (GetBucketPolicyStatus) ou a ACL
             concede acesso a AllUsers / AuthenticatedUsers
  EM_RISCO - não está público, mas o Block Public Access (bucket + conta) não
             está totalmente ativo: uma mudança de policy/ACL o exporia
  OK       - Block Public Access completo e nenhum acesso público
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field

import boto3
from botocore.exceptions import ClientError

PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}
PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


@dataclass
class BucketResult:
    bucket: str
    status: str = "OK"
    reasons: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def effective_pab(bucket_pab: dict | None, account_pab: dict | None) -> dict:
    """Uma proteção vale se estiver ativa no bucket OU na conta."""
    bucket_pab, account_pab = bucket_pab or {}, account_pab or {}
    return {k: bool(bucket_pab.get(k)) or bool(account_pab.get(k)) for k in PAB_KEYS}


def classify(pab: dict, policy_is_public: bool, acl_grants: list[dict]) -> tuple[str, list[str]]:
    reasons = []
    public = False

    if policy_is_public and not (pab["BlockPublicPolicy"] and pab["RestrictPublicBuckets"]):
        public = True
        reasons.append("Bucket policy concede acesso público")

    if not pab["IgnorePublicAcls"]:
        for grant in acl_grants:
            group = PUBLIC_GROUPS.get(grant.get("Grantee", {}).get("URI", ""))
            if group:
                public = True
                reasons.append(f"ACL concede {grant.get('Permission')} a {group}")

    missing = [k for k in PAB_KEYS if not pab[k]]
    if missing:
        reasons.append("Block Public Access incompleto: " + ", ".join(missing))

    if public:
        return "PUBLICO", reasons
    if missing:
        return "EM_RISCO", reasons
    return "OK", reasons


def _account_pab(session: boto3.session.Session) -> dict | None:
    try:
        account_id = session.client("sts").get_caller_identity()["Account"]
        cfg = session.client("s3control").get_public_access_block(AccountId=account_id)
        return cfg["PublicAccessBlockConfiguration"]
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchPublicAccessBlockConfiguration", "AccessDenied"):
            return None
        raise


def scan(session: boto3.session.Session) -> list[BucketResult]:
    s3 = session.client("s3")
    account_pab = _account_pab(session)
    results = []

    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        result = BucketResult(bucket=name)

        try:
            bucket_pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as e:
            bucket_pab = None
            if e.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                result.errors.append(f"PAB: {e.response['Error']['Code']}")

        try:
            policy_is_public = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
        except ClientError as e:
            policy_is_public = False
            if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
                result.errors.append(f"PolicyStatus: {e.response['Error']['Code']}")

        try:
            grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
        except ClientError as e:
            grants = []
            result.errors.append(f"ACL: {e.response['Error']['Code']}")

        result.status, result.reasons = classify(effective_pab(bucket_pab, account_pab), policy_is_public, grants)
        results.append(result)

    return results


ICONS = {"PUBLICO": "🔴", "EM_RISCO": "🟡", "OK": "🟢"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audita a exposição pública de buckets S3.")
    parser.add_argument("--profile", help="Perfil do AWS CLI")
    parser.add_argument("--json", action="store_true", help="Saída em JSON (para SIEM/SOAR/pipelines)")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # emojis no console do Windows

    session = boto3.session.Session(profile_name=args.profile)
    try:
        results = scan(session)
    except ClientError as e:
        print(f"Erro ao listar buckets: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2))
    else:
        if not results:
            print("Nenhum bucket encontrado na conta.")
        for r in results:
            line = f"{ICONS[r.status]} {r.status:<8} {r.bucket}"
            if r.reasons:
                line += " | " + "; ".join(r.reasons)
            if r.errors:
                line += " | erros: " + ", ".join(r.errors)
            print(line)

    # Exit code 1 se houver bucket público: permite usar como gate em CI
    return 1 if any(r.status == "PUBLICO" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
