# WebAuthSec – Authentication & Authorization Security Testbed

WebAuthSec is a Node.js and Express.js-based security testbed developed to explore and compare authentication and authorization mechanisms in web applications.

The project demonstrates why successful authentication alone is not sufficient to secure an application and why additional authorization checks, especially object-level access control, are essential.

It compares a baseline JWT-based security implementation with a hardened Four-Gate security pipeline through controlled security test scenarios.

## Problem Statement

A successfully authenticated user should not automatically be allowed to access every resource in an application.

For example, if a user changes a record ID in an API request and the application does not verify resource ownership, they may gain access to another user's private data. This is known as Insecure Direct Object Reference (IDOR), a common form of Broken Access Control.

WebAuthSec explores how layered security checks can help prevent such vulnerabilities.

## Project Objectives

- Understand the difference between authentication and authorization.
- Compare common authentication and authorization mechanisms.
- Demonstrate the limitations of basic JWT validation and role-based checks.
- Implement a layered Four-Gate security architecture.
- Test security behavior against simulated attack scenarios.
- Evaluate security effectiveness and request-processing latency.

## Security Architecture – Four-Gate Pipeline

The hardened implementation uses four sequential security gates:

| Gate   | Security Layer                        | Purpose                                                                                                   |
| ------ | ------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Gate 1 | JWT Cryptographic Validation          | Validates token signature and claims such as expiration, issuer, and audience.                            |
| Gate 2 | Login-Time Contextual Risk Assessment | Evaluates login context using factors such as login retries, IP consistency, and User-Agent consistency.  |
| Gate 3 | Role and Permission Validation (RBAC) | Checks whether the user's role is permitted to perform the requested operation.                           |
| Gate 4 | Object-Level Authorization            | Verifies whether the user owns the requested resource or has an explicitly permitted administrative role. |

Requests that fail a required security check are rejected.

## Implementation

WebAuthSec provides two security modes for comparison.

### Mode 1 – Baseline Security

- JWT-based authentication.
- Basic role-based access control.
- Limited authorization checks.
- Does not enforce the same contextual and object-ownership checks as the hardened mode.

### Mode 2 – Hardened Security

- JWT cryptographic and claim validation.
- Login-time contextual risk assessment.
- Role and permission validation.
- Object-level ownership verification.
- Security decision monitoring and redacted audit logs.

## Attack Scenarios Tested

The prototype evaluates the following simulated scenarios:

- Horizontal privilege escalation / IDOR
- Vertical privilege escalation
- Invalid or tampered JWTs
- Suspicious login behavior
- Legitimate resource access

## Experimental Results

The implementation was evaluated using 100 synthetic HTTP test scenarios.

| Metric                                   | Baseline |    Hardened |
| ---------------------------------------- | -------: | ----------: |
| Total simulated attacks                  |       60 |          60 |
| Attacks blocked                          |       19 |          60 |
| Attack blocking rate                     |    31.7% |        100% |
| Legitimate requests incorrectly rejected |        — | 0 out of 40 |

### Performance Comparison

| Configuration               | Mean Latency |
| --------------------------- | -----------: |
| Baseline JWT + RBAC         |     4.107 ms |
| Hardened Four-Gate Pipeline |     4.275 ms |
| Additional Mean Latency     |     0.168 ms |

**Interpretation:** In this controlled test environment, the hardened implementation blocked all 60 simulated attacks without incorrectly rejecting any of the 40 legitimate requests. The additional mean request-processing latency was 0.168 ms.

These results apply only to the defined synthetic test scenarios and local execution environment. They do not establish production-scale security or performance guarantees.

## Technology Stack

- **Runtime:** Node.js
- **Backend:** Express.js
- **Authentication:** JSON Web Tokens (JWT)
- **Authorization:** Role-Based Access Control (RBAC) and object-level authorization
- **Frontend:** HTML, CSS, and JavaScript
- **Testing:** Synthetic HTTP security scenarios

## Comparative Research Scope

The theoretical comparative study also examines:

- Session-based authentication
- JSON Web Tokens (JWT)
- OAuth 2.0
- OpenID Connect (OIDC)
- Single Sign-On (SSO)
- FIDO2 / WebAuthn
- Role-Based Access Control (RBAC)
- Attribute-Based Access Control (ABAC)

These mechanisms are part of the research comparison; they are not all implemented in the prototype.

## Getting Started

### Prerequisites

- Node.js
- npm
- Git

### Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/aditiyatnalkar20/WebAuthSec.git
   ```

2. Navigate to the project directory:

   ```bash
   cd WebAuthSec
   ```

3. Install dependencies:

   ```bash
   npm install
   ```

4. Create your local environment file from the example:

   ```bash
   cp .env.example .env
   ```

   On Windows PowerShell, you can use:

   ```powershell
   Copy-Item .env.example .env
   ```

5. Configure the required environment variables in `.env` using your own local values.

6. Start the application using the command configured in `package.json`. If the application has no start script, run:

   ```bash
   node server.js
   ```

7. Open the local URL displayed by the server in your browser.

## Project Limitations

- Uses synthetic users and test data.
- Contextual risk assessment is simulated using login parameters.
- Performance measurements were collected in a local environment.
- The prototype is not a production-ready authentication or authorization framework.
- Theoretical comparison of some mechanisms does not mean they are implemented in the application.

## Key Learning Outcomes

Through this project, I explored:

- Authentication versus authorization.
- JWT validation and token security.
- Role-based and object-level access control.
- IDOR and privilege escalation vulnerabilities.
- Layered security architecture.
- Security testing and performance benchmarking.
- Backend development using Node.js and Express.js.

## Future Improvements

- Expand automated security test coverage.
- Add persistent storage for users and audit events.
- Introduce automated integration testing.
- Evaluate the implementation under higher concurrent request loads.
- Improve monitoring and security reporting.

## Author

**Aditi Yatnalkar**

Electronics and Telecommunication Engineering Student

[GitHub Profile](https://github.com/aditiyatnalkar20)

---

_Developed as a practical exploration of authentication, authorization, and layered security in web applications._
