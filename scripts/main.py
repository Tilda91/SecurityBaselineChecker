print()
print ("Security Baseline Checker resultat:")
print()

import csv
from pathlib import Path

def read_computers(csv_path):
    computers = []

    with csv_path.open(newline='', encoding='utf-8') as csvfile:
        reader = csv.DictReader(csvfile)
    
        for row in reader: 
            computer = {
                'hostname': row['hostname'],
                'os': row['os'],
                'antivirus_enabled': row['antivirus_enabled'].strip() .lower() == 'true',
                'patch_age_days': int (row['patch_age_days']),
             'admin_accounts': int (row['admin_accounts']),
            }
            computers.append (computer)
    return computers

def check_computer(computer):
    findings = []

    if computer['antivirus_enabled'] == False:
        findings.append({'hostname': computer['hostname'], 'rule': 'R1', 'level': 'WARNING', 'message': 'Endpointskydd saknas.'})

    if computer['patch_age_days'] > 30:
        findings.append({'hostname': computer['hostname'], 'rule': 'R2', 'level': 'WARNING', 'message': 'Uppdateringsstatus behöver granskas.'})

    if computer['admin_accounts'] >= 4:
        findings.append({'hostname': computer['hostname'], 'rule': 'R3', 'level': 'REVIEW', 'message': 'Antalet adminkonton ska granskas.'})

    return findings

def report(computers, findings):
        print(f'Antal analyserade system: {len(computers)}')
        print(f'Antal fynd: {len(findings)}')
        print()

        if len(findings) == 0:
            print('Inga avvikelser hittades. Alla system uppfyller säkerhetsbaslinjen.')
        else:
            for finding in findings:
                print(f'{finding["hostname"]} - {finding["rule"]} - {finding["level"]}: {finding["message"]}')

def write_report(computers, findings, report_path):

    report_path.parent.mkdir(exist_ok=True)

    with report_path.open('w', encoding='utf-8') as reportfile:

        reportfile.write('Security Baseline Checker - rapport\n')
        reportfile.write('\n')

        reportfile.write('Körningssammanfattning\n')
        reportfile.write(f'Antal analyserade system: {len(computers)}\n')
        reportfile.write(f'Antal fynd: {len(findings)}\n')
        reportfile.write('\n')

        if len(findings) == 0:
            reportfile.write('Inga fynd. Inga granskningsbehov identifierades.\n')

        else:
            for finding in findings:
                reportfile.write(f'Fynd: {finding["hostname"]} - {finding["rule"]} - {finding["level"]}: {finding["message"]}\n')

        reportfile.write('\n')
        reportfile.write('Observera: raderna ovan är fynd och granskningsbehov, inte bekräftade incidenter.\n')

csv_path = Path(__file__).parent.parent / "input" / "endpoints.csv"
computers = read_computers (csv_path)

all_findings = []
for computer in computers:
    all_findings.extend(check_computer(computer))

report(computers, all_findings)
report_path = Path(__file__).parent.parent / 'output' / 'security_report.txt'
write_report(computers, all_findings, report_path)
print()
print(f'Rapporten har sparats i: {report_path}')
