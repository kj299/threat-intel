# Compliance Framework Mapping

Map findings to common control frameworks. Structured definitions live in [../spec.yaml](../spec.yaml) under `compliance_mapping`.

| Framework | Threat Intel | Vulnerability Mgmt | Incident Response | Other |
|-----------|--------------|---------------------|--------------------|-------|
| NIST CSF 2.0           | ID.RA-01, ID.RA-02, ID.RA-03 | ID.RA-01, PR.PS-02 | RS.MA-02, RS.MA-03, RS.MA-04 | |
| ISO 27001:2022         | A.5.7, A.8.8 | A.8.8, A.8.9 | | |
| PCI DSS 4.0.1          | 5.2, 6.3, 11.3 | 6.3, 11.3 | | |
| DORA (EU)              | Article 13 | | Article 17, Article 19 | |
| NYDFS 23 NYCRR 500     | 500.05, 500.09 | 500.05 | | |
| SOX                    | | | | IT controls: Section 404 |
| GDPR                   | | | breach notification | |

Two rows are easy to write from memory and get wrong, so they were read at their source on 2027-01-02:

- **NIST CSF 2.0** writes its identifiers with two digits and withdrew several of CSF 1.1's. By NIST's own catalogue PR.IP-12 became ID.RA-01 and PR.PS-02, and RS.AN-01 and RS.AN-02 became RS.MA-02, RS.MA-03 and RS.MA-04. Do not cite a withdrawn identifier under the heading CSF 2.0.
- **NYDFS 500.05** is the section on vulnerability management. 500.07 is access privileges; cite it for a finding about access, not for a patch.

PCI DSS 4.0 was retired on 2024-12-31. Version 4.0.1 added and removed no requirement, so the numbers are the same.
