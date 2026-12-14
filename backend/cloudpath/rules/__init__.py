from . import (
    cloudtrail_evasion,
    ec2_imdsv1,
    lambda_code_update,
    lambda_config_update,
    lambda_env_secrets,
    passrole_ec2,
    passrole_lambda,
    permission_rules,
    s3_public,
)

RULES = [
    lambda_code_update.run,
    lambda_config_update.run,
    permission_rules.run,
    passrole_lambda.run,
    passrole_ec2.run,
    cloudtrail_evasion.run,
    lambda_env_secrets.run,
    s3_public.run,
    ec2_imdsv1.run,
]

# Number of distinct rule ids CloudPath can report (shown in the UI next to the risk score):
# the two Lambda rules, PASSROLE-LAMBDA, PASSROLE-EC2, CLOUDTRAIL-EVASION,
# LAMBDA-ENV-SECRETS, S3-PUBLIC-BUCKET, EC2-IMDSV1, ASSUME-ROLE-CHAIN and one
# rule per data-driven IAM permission spec. ASSUME-ROLE-CHAIN is not in RULES
# because it needs the single-step findings as input; analyze.py calls it
# separately.
RULE_COUNT = 9 + len(permission_rules.SPECS)
