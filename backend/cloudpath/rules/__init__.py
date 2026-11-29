from . import lambda_code_update, passrole_lambda, permission_rules

RULES = [lambda_code_update.run, permission_rules.run, passrole_lambda.run]
