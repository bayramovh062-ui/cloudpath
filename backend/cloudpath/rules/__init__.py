from . import lambda_code_update, lambda_config_update, passrole_lambda, permission_rules

RULES = [
    lambda_code_update.run,
    lambda_config_update.run,
    permission_rules.run,
    passrole_lambda.run,
]

# Number of distinct rule ids CloudPath can report (shown in the UI next to the risk score):
# the two Lambda rules, PASSROLE-LAMBDA, ASSUME-ROLE-CHAIN and one rule per
# data-driven IAM permission spec. ASSUME-ROLE-CHAIN is not in RULES because it
# needs the single-step findings as input; analyze.py calls it separately.
RULE_COUNT = 4 + len(permission_rules.SPECS)
