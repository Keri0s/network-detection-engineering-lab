"""Convert a Wazuh 5.0 Sigma rule (YAML) into a Content Manager API request body.

Usage: python yaml2body.py <rule.yml> <integration-uuid> <out.json>
"""
import json
import sys

import yaml

rule_file, integration, out_file = sys.argv[1], sys.argv[2], sys.argv[3]
with open(rule_file, encoding="utf-8") as fh:
    resource = yaml.safe_load(fh)
with open(out_file, "w", encoding="utf-8") as fh:
    json.dump({"integration": integration, "resource": resource}, fh)
print(f"{rule_file} -> {out_file}")
