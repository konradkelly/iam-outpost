import logging
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

def normalize_to_list(value: str | list[str] | None) -> list[str]:
    """AWS IAM JSON allows Action/Resource to be a string or a list."""
    if value is None:
        return []
    return [value] if isinstance(value, str) else value

def find_wildcard_statements(policy_doc: dict) -> list[dict]:
    """Inspect an IAM policy document for Allow statements with '*' actions."""
    findings = []
    for stmt in policy_doc.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        actions = normalize_to_list(stmt.get("Action"))
        resources = normalize_to_list(stmt.get("Resource"))
        risky_actions = [a for a in actions if a == '*' or a.endswith(":*")]
        if risky_actions:
            findings.append({
                "sid": stmt.get("Sid", "NoSid"),
                "risky_actions": risky_actions,
                "resources": resources,
            })
    return findings
    
def scan_customer_managed_policies(session: boto3.Session) -> list[dict]:
    """Scan all customer-managed IAM policies in the account."""
    iam = session.client("iam")
    results = []
    
    try:
        paginator = iam.get_paginator("list_policies")
        # Scope='Local' filters out default AWS-managed policies
        for page in paginator.paginate(Scope="Local"):
            for policy in page.get("Policies", []):
                arn = policy["Arn"]
                version_id = policy["DefaultVersionId"]
                
                try:
                    version = iam.get_policy_version(
                        PolicyArn=arn, VersionId=version_id
                    )
                    doc = version["PolicyVersion"]["Document"]
                    risky_stmts = find_wildcard_statements(doc)
                    
                    if risky_stmts:
                        results.append({
                            "policy_name": policy["PolicyName"],
                            "policy_arn": arn,
                            "attachment_count": policy["AttachmentCount"],
                            "findings": risky_stmts,
                        })
                except ClientError as err:
                    logger.error("Failed reading policy %s: %s", arn, err)

    except ClientError as err:
        logger.critical("IAM enumeration failed: %s", err)
        raise

    return results     
        
    