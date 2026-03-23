# TrustGuard

AI-powered smart contract security auditing registry on Stacks blockchain with Bitcoin-level security.

## Overview

TrustGuard is a decentralized audit registry that provides transparent, verifiable smart contract security analysis through AI-powered vulnerability detection. The protocol maintains an immutable on-chain record of audit requests, analysis reports, security findings, and dispute resolutions, creating a permanent trust layer for smart contract deployments.

## Key Features

- **Open Submission System**: Anyone can submit contracts for AI-powered security analysis
- **Immutable Audit Trail**: Complete analysis reports stored permanently on-chain
- **Threat Level Scoring**: Standardized 0-100 security scoring for consistent risk assessment
- **Certified Analysts**: Whitelist-based verification system for approved AI auditor agents
- **Dispute Mechanism**: Built-in challenge system for requesters to contest findings
- **Decentralized Storage**: Full reports referenced via IPFS for transparency
- **Bitcoin-Secured**: Inherits Bitcoin's security guarantees through Stacks consensus

## Architecture

### System Components

1. **Request Ledger**: Tracks all contracts submitted for security analysis
2. **Analysis Reports**: Stores AI-generated vulnerability assessments with detailed breakdowns
3. **Challenge System**: Manages disputes and challenges to audit findings
4. **Analyst Registry**: Controls which AI agents have verification rights

### Audit Lifecycle States

All submissions progress through three states:
- **pending**: Awaiting security analysis
- **completed**: Analysis report published and available
- **disputed**: Requester has challenged the findings

## Smart Contract Functions

### Administrative Functions

#### `guard-certify-analyst`
Grant analysis submission rights to an AI auditor agent.

```clarity
(guard-certify-analyst (analyst principal))
```

**Authorization:** Contract controller only  
**Returns:** `(ok true)` on success

#### `guard-decertify-analyst`
Revoke analysis submission rights from an AI auditor agent.

```clarity
(guard-decertify-analyst (analyst principal))
```

**Authorization:** Contract controller only  
**Returns:** `(ok true)` on success

### Public Functions

#### `guard-submit-request`
Submit a smart contract for AI-powered security analysis.

```clarity
(guard-submit-request 
  (guard-project-name (string-ascii 64))
  (guard-code-digest (buff 32)))
```

**Parameters:**
- `guard-project-name`: Human-readable project identifier
- `guard-code-digest`: SHA-256 hash of the contract source code

**Returns:** Request ID (uint)  
**Authorization:** Open to all users

**Example:**
```clarity
(contract-call? .trust-guard guard-submit-request 
  "DeFiVault-v2.0" 
  0xabcdef1234567890...)
```

#### `guard-submit-analysis`
Publish an AI-generated security analysis report for a submitted contract.

```clarity
(guard-submit-analysis
  (guard-request-id      uint)
  (guard-threat-level    uint)
  (guard-findings-count  uint)
  (guard-critical-count  uint)
  (guard-high-count      uint)
  (guard-medium-count    uint)
  (guard-low-count       uint)
  (guard-storage-link    (string-ascii 128)))
```

**Parameters:**
- `guard-request-id`: Target request identifier
- `guard-threat-level`: Overall threat score (0-100)
- `guard-findings-count`: Total vulnerabilities detected
- `guard-critical-count`: Critical severity findings
- `guard-high-count`: High severity findings
- `guard-medium-count`: Medium severity findings
- `guard-low-count`: Low severity findings
- `guard-storage-link`: IPFS CID of comprehensive report

**Returns:** `(ok true)` on success  
**Authorization:** Certified analysts only

#### `guard-raise-challenge`
Contest a security analysis report's findings.

```clarity
(guard-raise-challenge
  (guard-request-id uint)
  (guard-rationale (string-ascii 256)))
```

**Parameters:**
- `guard-request-id`: Request to challenge
- `guard-rationale`: Detailed explanation for the dispute

**Returns:** `(ok true)` on success  
**Authorization:** Original requester only

#### `guard-resolve-challenge`
Resolve a dispute and restore "completed" status.

```clarity
(guard-resolve-challenge (guard-request-id uint))
```

**Authorization:** Contract controller only  
**Returns:** `(ok true)` on success

### Read-Only Functions

#### `guard-get-request`
Retrieve submission details for a specific request.

```clarity
(guard-get-request (guard-request-id uint))
```

**Returns:** Request record or none

#### `guard-get-analysis`
Retrieve security analysis report for a request.

```clarity
(guard-get-analysis (guard-request-id uint))
```

**Returns:** Analysis report or none

#### `guard-get-challenge`
Retrieve challenge details for a request.

```clarity
(guard-get-challenge (guard-request-id uint))
```

**Returns:** Challenge record or none

#### `guard-verify-analyst`
Check if a principal is a certified analyst.

```clarity
(guard-verify-analyst (analyst principal))
```

**Returns:** `true` if certified, `false` otherwise

#### `guard-get-total-requests`
Get total number of contracts submitted for analysis.

```clarity
(guard-get-total-requests)
```

**Returns:** Total request count (uint)

#### `guard-get-total-analyses`
Get total number of completed security analyses.

```clarity
(guard-get-total-analyses)
```

**Returns:** Completed analysis count (uint)

#### `guard-get-threat-level`
Get threat level score for a specific request.

```clarity
(guard-get-threat-level (guard-request-id uint))
```

**Returns:** Threat level (some uint) or none if not analyzed

## Threat Level Scoring System

TrustGuard uses a standardized 0-100 threat assessment scale:

| Score Range | Threat Level | Recommendation |
|-------------|--------------|----------------|
| 0-20 | **Minimal** | Safe to deploy, minor improvements suggested |
| 21-40 | **Low** | Generally safe, review recommended findings |
| 41-60 | **Moderate** | Address issues before mainnet deployment |
| 61-80 | **High** | Significant vulnerabilities, fixes required |
| 81-100 | **Critical** | Severe security risks, do NOT deploy |

### Vulnerability Severity Classifications

Analysis reports categorize findings by severity:

- **Critical**: Direct fund loss, immediate exploitation possible, contract compromise
- **High**: Major security flaws, complex exploitation paths, significant risk
- **Medium**: Moderate vulnerabilities, edge case exploits, conditional risks
- **Low**: Code quality issues, best practice violations, informational findings

## Complete Audit Workflow

### Standard Analysis Flow

```
1. Developer → guard-submit-request()
   ├─ Project assigned request ID
   └─ Status: "pending"

2. AI Analyst → guard-submit-analysis()
   ├─ Performs automated security analysis
   ├─ Uploads comprehensive report to IPFS
   ├─ Submits findings with threat scoring
   └─ Status: "completed"

3. Developer Reviews Findings
   ├─ OPTION A: Accept findings → No further action
   └─ OPTION B: Contest findings → guard-raise-challenge()
       └─ Status: "disputed"

4. Controller → guard-resolve-challenge()
   └─ Status: "completed"
```

## Error Codes

| Code | Constant | Description |
|------|----------|-------------|
| u100 | `ERR-GUARD-ACCESS-DENIED` | Caller lacks required permissions |
| u101 | `ERR-GUARD-ALREADY-EXISTS` | Request already registered |
| u102 | `ERR-GUARD-NOT-FOUND` | Request ID does not exist |
| u103 | `ERR-GUARD-SCORE-OUT-OF-RANGE` | Threat level outside 0-100 range |
| u104 | `ERR-GUARD-ANALYSIS-EXISTS` | Analysis already published for request |
| u105 | `ERR-GUARD-STATUS-MISMATCH` | Invalid state transition attempted |

## Data Structures

### Request Ledger Entry
```clarity
{
  guard-requester:       principal,
  guard-project-name:    (string-ascii 64),
  guard-code-digest:     (buff 32),
  guard-submission-time: uint,
  guard-status:          (string-ascii 16)
}
```

### Analysis Report Entry
```clarity
{
  guard-analyst:         principal,
  guard-threat-level:    uint,
  guard-findings-count:  uint,
  guard-critical-count:  uint,
  guard-high-count:      uint,
  guard-medium-count:    uint,
  guard-low-count:       uint,
  guard-storage-link:    (string-ascii 128),
  guard-completion-time: uint
}
```

### Challenge Log Entry
```clarity
{
  guard-challenger:      principal,
  guard-rationale:       (string-ascii 256),
  guard-challenge-time:  uint
}
```

## Integration Examples

### Submit Contract for Security Analysis

```clarity
;; Calculate SHA-256 hash of contract source off-chain
(contract-call? .trust-guard guard-submit-request
  "TokenSwap-Protocol"
  0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08)
```

### Query Analysis Status and Results

```clarity
;; Check submission details
(contract-call? .trust-guard guard-get-request u5)

;; Retrieve analysis report
(contract-call? .trust-guard guard-get-analysis u5)

;; Get threat level score
(contract-call? .trust-guard guard-get-threat-level u5)
```

### Challenge Analysis Results

```clarity
(contract-call? .trust-guard guard-raise-challenge
  u5
  "The reported integer overflow is prevented by our SafeMath implementation.")
```

## Security Considerations

1. **Report Immutability**: Once published, analysis reports cannot be modified
2. **Access Control**: Only whitelisted analysts can publish reports
3. **Ownership Validation**: Only original requesters can challenge findings
4. **Single Analysis Rule**: Each request limited to one analysis report
5. **State Machine**: Strict enforcement of valid state transitions

## Use Cases

- **Pre-Deployment Validation**: Verify contract security before mainnet launch
- **Continuous Monitoring**: Regular re-analysis of deployed contracts
- **Due Diligence**: Third-party verification for users and investors
- **Compliance**: Demonstrate security practices for regulatory requirements
- **Bug Bounty Programs**: Reference point for vulnerability disclosure

## Contributing

Contributions are welcome! 