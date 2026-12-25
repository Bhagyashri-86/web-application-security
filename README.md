\# Web Application Security Assessment Engine



\## 1. Project Overview



A Python-based web application security assessment engine built with Flask. It scans authorized local web applications, checks common security controls, and generates HTML and CSV reports.



The project uses a modular architecture so that security checks, authentication, request validation and report generation can be maintained separately.



\## 2. Technology Stack



\- Python 3.10+

\- Flask

\- Requests

\- Pytest

\- HTML, CSS

\- CSV



\## 3. Project Structure



```text

BackendChallenge/

├── app.py

├── requirements.txt

├── scanner/

│   ├── \_\_init\_\_.py

│   ├── authentication.py

│   ├── checks.py

│   ├── engine.py

│   └── security.py

├── reports/

│   ├── \_\_init\_\_.py

│   ├── html\_report.py

│   └── csv\_report.py

├── templates/

│   ├── index.html

│   └── results.html

├── tests/

│   ├── test\_app.py

│   ├── test\_reports.py

│   └── test\_security.py

└── sample\_reports/

&#x20;   ├── actual\_security\_report.html

&#x20;   └── actual\_security\_report.csv

```



\## 4. Installation



Clone or extract the project and open its directory.



Install dependencies:



```bash

python -m pip install -r requirements.txt

```



\## 5. Start the Test Lab



Start the mixed lab:



```bash

cd path/to/SecOps-Assessment-Lab/challenge

python lab.py

```



The mixed lab runs at:



`http://127.0.0.1:8081`



For the secure comparison lab, use another terminal:



```bash

python lab.py --variant secure --port 8082

```



\## 6. Start the Flask Application



Open a new terminal in the BackendChallenge directory:



```bash

python -c "import app; print('Loaded:', app.\_\_file\_\_); app.app.run(host='127.0.0.1', port=5001, debug=False)"

```



Open:



`http://127.0.0.1:5001`



\## 7. Security Checks



The engine implements eight security checks:



| ID | Security Check |

|---|---|

| WEB-001 | Clickjacking protection |

| WEB-002 | MIME-sniffing protection |

| WEB-003 | Session cookie HttpOnly |

| WEB-004 | Session cookie SameSite |

| WEB-005 | Unauthenticated profile access |

| WEB-006 | Admin-only access control |

| WEB-007 | Private profile cache control |

| WEB-008 | Debug information disclosure |



The scanner supports public and full assessment modes.



\## 8. API Endpoints



| Method | Endpoint | Purpose |

|---|---|---|

| GET | `/` | Web dashboard |

| GET | `/health` | Application health |

| POST | `/scan` | Start scan through web form |

| POST | `/api/scan` | Start scan through JSON API |

| POST | `/download/html` | Generate and download HTML report |

| POST | `/download/csv` | Generate and download CSV report |



Example API request:



```json

{

&#x20; "target": "http://127.0.0.1:8081",

&#x20; "scan\_type": "full"

}

```



\## 9. Running Tests



Run the complete automated test suite:



```bash

python -m pytest -v

```



Current test result: 14 passed.



The tests cover URL validation, report generation, HTML escaping, CSV formula-injection protection and Flask endpoints.



\## 10. Sample Assessment Results



The supplied mixed lab produced:



\- Total checks: 8

\- Passed: 4

\- Failed: 4

\- Inconclusive: 0

\- Errors: 0



Example reports are available in the `sample\_reports` directory.



\## 11. Security and Limitations



\- The scanner is designed for authorized local loopback targets.

\- HTTP requests use timeouts.

\- Redirect destinations are validated against the authorized origin.

\- HTML report values are escaped.

\- CSV values are protected against spreadsheet formula injection.

\- Authentication credentials and session cookies should not be included in logs or reports.

\- The supplied lab is a synthetic assessment environment. Results should not be interpreted as a production penetration test.

\- The current automated test suite uses mocked or local application behavior for its covered cases. It does not establish coverage of every possible network failure or concurrency scenario.



\## 12. Future Improvements



\- Additional security checks.

\- Improved scan history and report management.

\- More automated integration tests.

\- Configurable scan policies.

\- Concurrent scan handling.



