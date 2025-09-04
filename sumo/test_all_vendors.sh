#!/bin/bash
# Test script to replay sample data from all 6 configured vendors

echo "🚀 Testing all 6 vendors with sample data"
echo "=========================================="

# Activate virtual environment
source venv/bin/activate

echo ""
echo "1️⃣ Testing Windows Events + CrowdStrike (T1003.001)..."
python sumo/replay.py --limit 20 datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml

echo ""
echo "2️⃣ Testing AWS CloudTrail (T1078)..."
python sumo/replay.py --limit 10 datasets/attack_techniques/T1078/aws_createaccesskey/aws_createaccesskey.yml

echo ""
echo "3️⃣ Testing Okta (T1110)..."
python sumo/replay.py --limit 10 datasets/attack_techniques/T1110/okta_multiple_accounts_lockout/okta_multiple_accounts_lockout.yml

echo ""
echo "4️⃣ Testing Azure AD (T1078.004)..."
python sumo/replay.py --limit 5 datasets/attack_techniques/T1078.004/azuread/azuread.yml

echo ""
echo "5️⃣ Testing Office 365 (T1098)..."
python sumo/replay.py --limit 5 datasets/attack_techniques/T1098/o365_add_app_registration_owner/o365_add_app_registration_owner.yml

echo ""
echo "✅ All vendor tests complete!"
echo ""
echo "Query in Sumo Logic with:"
echo "  _sourceCategory=\"csiem/attack_data/*\""
echo "  | timeslice 1m"
echo "  | count by _sourceCategory"