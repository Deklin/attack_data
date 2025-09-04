#!/bin/bash
# Test script for multi-vendor attack scenario
# Simulates a credential access attack chain across cloud and endpoint

echo "🎯 Multi-Vendor Attack Simulation: Credential Access Chain"
echo "=========================================================="
echo ""
echo "Simulating T1078 (Valid Accounts) + T1098 (Account Manipulation) attack chain"
echo ""

# Activate virtual environment
source venv/bin/activate

echo "📍 Stage 1: Initial Cloud Account Compromise"
echo "----------------------------------------------"
echo "1️⃣ AWS CloudTrail - Suspicious access key creation (T1078)"
python sumo/replay.py --limit 10 datasets/attack_techniques/T1078/aws_createaccesskey/aws_createaccesskey.yml

echo ""
echo "📍 Stage 2: Persistence via Account Manipulation"  
echo "----------------------------------------------"
echo "2️⃣ Office 365 - Adding app registration owner (T1098)"
python sumo/replay.py --limit 5 datasets/attack_techniques/T1098/o365_add_app_registration_owner/o365_add_app_registration_owner.yml

echo ""
echo "3️⃣ Azure AD - Account manipulation (T1098)"
python sumo/replay.py --limit 5 datasets/attack_techniques/T1078.004/azuread/azuread.yml

echo ""
echo "📍 Stage 3: Lateral Movement to On-Premises"
echo "----------------------------------------------"
echo "4️⃣ Windows Events - Credential dumping preparation (T1003.001)"
python sumo/replay.py --limit 20 datasets/attack_techniques/T1003.001/atomic_red_team/atomic_red_team.yml

echo ""
echo "5️⃣ CrowdStrike Falcon - Detection of suspicious process (T1055)"
python sumo/replay.py --limit 10 datasets/attack_techniques/T1055/cobalt_strike/cobalt_strike.yml

echo ""
echo "📍 Stage 4: Linux Compromise"
echo "----------------------------------------------"
echo "6️⃣ Linux Sysmon - Credential access on Linux (T1003.008)"
python sumo/replay.py --limit 20 datasets/attack_techniques/T1003.008/copy_file_stdoutpipe/copy_file_stdoutpipe.yml

echo ""
echo "📍 Stage 5: Identity Provider Attack"
echo "----------------------------------------------"
echo "7️⃣ Okta - Brute force attempts (T1110)"
python sumo/replay.py --limit 10 datasets/attack_techniques/T1110/okta_multiple_accounts_lockout/okta_multiple_accounts_lockout.yml

echo ""
echo "✅ Attack simulation complete!"
echo ""
echo "📊 Summary:"
echo "- 7 different vendors/sources used"
echo "- Multiple MITRE ATT&CK techniques demonstrated"
echo "- Cloud → On-Premises → Linux attack path"
echo ""
echo "Query in Sumo Logic:"
echo '  _sourceCategory="csiem/attack_data/*"'
echo "  | timeslice 1m"
echo "  | count by _sourceCategory, _parser"