\# Submission Instructions



\## Project

Web Application Security Assessment Engine



\## Requirements

\- Python 3.10 or later

\- pip

\- Internet access for installing dependencies



\## Setup



1\. Extract the project ZIP.

2\. Open PowerShell in the project directory.

3\. Install dependencies:



&#x20;  `python -m pip install -r requirements.txt`



4\. Start the supplied mixed lab on port 8081.

5\. Start the Flask application on port 5001 using the command in README.md.



\## Run the Assessment



Open the dashboard:



`http://127.0.0.1:5001`



Select the target:



`http://127.0.0.1:8081`



Choose public or full scan mode and start the assessment.



\## API



Endpoint: `POST /api/scan`



Example request:



```json

{

&#x20; "target": "http://127.0.0.1:8081",

&#x20; "scan\_type": "full"

}

```



\## Reports



HTML and CSV reports can be generated using the report endpoints.



Example assessment reports are included in:



`sample\_reports/`



\## Run Automated Tests



`python -m pytest -v`



Verified result: 14 passed.



\## Test Credentials



The supplied lab provides these test accounts:



\- Analyst: analyst / analyst-lab

\- Admin: admin / admin-lab



These credentials are for the supplied local lab only.



\## Limitations



The scanner is restricted to authorized loopback targets and the implemented eight security checks. Findings represent the behavior of the supplied synthetic lab.



\## Submission Contents



\- Python application source code

\- Security scanner modules

\- HTML and CSV report generators

\- Web templates

\- Automated tests

\- Sample assessment reports

\- README.md

\- SUBMISSION.md



