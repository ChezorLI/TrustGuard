;; ============================================================
;; TrustGuard - AI Smart Contract Auditor Registry
;; Built on Stacks (Clarity 4) | Bitcoin-secured
;; ============================================================
;;
;; This contract serves as the on-chain registry for TrustGuard.
;; It allows:
;;   - Registering contracts submitted for audit
;;   - Storing AI-generated audit reports on-chain
;;   - Tracking vulnerability severity scores
;;   - Managing auditor roles (owner + approved AI agents)
;;   - Allowing contract owners to acknowledge/dispute findings
;; ============================================================


;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant GUARD-CONTROLLER tx-sender)

(define-constant ERR-GUARD-ACCESS-DENIED       (err u100))
(define-constant ERR-GUARD-ALREADY-EXISTS      (err u101))
(define-constant ERR-GUARD-NOT-FOUND           (err u102))
(define-constant ERR-GUARD-SCORE-OUT-OF-RANGE  (err u103))
(define-constant ERR-GUARD-ANALYSIS-EXISTS     (err u104))
(define-constant ERR-GUARD-STATUS-MISMATCH     (err u105))


;; ============================================================
;; DATA MAPS & VARS
;; ============================================================

;; Approved AI auditor agents (principals allowed to submit reports)
(define-map guard-verified-analysts principal bool)

;; Registry of submitted contracts awaiting or having received audits
;; Key: guard-request-id (uint, auto-incremented)
(define-map guard-request-ledger
  { guard-request-id: uint }
  {
    guard-requester:       principal,          ;; who submitted the contract for audit
    guard-project-name:    (string-ascii 64),
    guard-code-digest:     (buff 32),          ;; sha256 hash of the contract source
    guard-submission-time: uint,               ;; burn-block-height at submission
    guard-status:          (string-ascii 16)   ;; "pending" | "completed" | "disputed"
  }
)

;; Audit reports submitted by approved AI agents
;; Key: guard-request-id
(define-map guard-analysis-reports
  { guard-request-id: uint }
  {
    guard-analyst:         principal,
    guard-threat-level:    uint,               ;; 0 (clean) to 100 (critical)
    guard-findings-count:  uint,               ;; total vulnerabilities found
    guard-critical-count:  uint,
    guard-high-count:      uint,
    guard-medium-count:    uint,
    guard-low-count:       uint,
    guard-storage-link:    (string-ascii 128), ;; IPFS CID pointing to full AI report
    guard-completion-time: uint                ;; burn-block-height at audit submission
  }
)

;; Disputes raised by contract submitters
(define-map guard-challenge-logs
  { guard-request-id: uint }
  {
    guard-challenger:      principal,
    guard-rationale:       (string-ascii 256),
    guard-challenge-time:  uint
  }
)

;; Auto-increment counter for request IDs
(define-data-var guard-request-nonce uint u0)

;; Total audits completed
(define-data-var guard-total-analyses uint u0)


;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-guard-controller)
  (is-eq tx-sender GUARD-CONTROLLER)
)

(define-private (is-guard-verified-analyst)
  (default-to false (map-get? guard-verified-analysts tx-sender))
)

(define-private (next-guard-request-id)
  (let ((current (var-get guard-request-nonce)))
    (var-set guard-request-nonce (+ current u1))
    current
  )
)

;; Threat level must be 0-100
(define-private (guard-valid-threat-level (score uint))
  (<= score u100)
)


;; ============================================================
;; ADMIN FUNCTIONS
;; ============================================================

;; Add an approved AI auditor agent
(define-public (guard-certify-analyst (analyst principal))
  (begin
    (asserts! (is-guard-controller) ERR-GUARD-ACCESS-DENIED)
    (map-set guard-verified-analysts analyst true)
    (ok true)
  )
)

;; Remove an approved AI auditor agent
(define-public (guard-decertify-analyst (analyst principal))
  (begin
    (asserts! (is-guard-controller) ERR-GUARD-ACCESS-DENIED)
    (map-delete guard-verified-analysts analyst)
    (ok true)
  )
)


;; ============================================================
;; CORE PUBLIC FUNCTIONS
;; ============================================================

;; Submit a contract for auditing
;; Anyone can submit a contract; they provide the name and source hash
(define-public (guard-submit-request
    (guard-project-name (string-ascii 64))
    (guard-code-digest (buff 32)))
  (let ((new-id (next-guard-request-id)))
    (map-set guard-request-ledger
      { guard-request-id: new-id }
      {
        guard-requester:       tx-sender,
        guard-project-name:    guard-project-name,
        guard-code-digest:     guard-code-digest,
        guard-submission-time: burn-block-height,
        guard-status:          "pending"
      }
    )
    (ok new-id)
  )
)

;; Submit an AI-generated audit report for a registered contract
;; Only approved auditor agents can call this
(define-public (guard-submit-analysis
    (guard-request-id      uint)
    (guard-threat-level    uint)
    (guard-findings-count  uint)
    (guard-critical-count  uint)
    (guard-high-count      uint)
    (guard-medium-count    uint)
    (guard-low-count       uint)
    (guard-storage-link    (string-ascii 128)))
  (begin
    (asserts! (is-guard-verified-analyst) ERR-GUARD-ACCESS-DENIED)
    (asserts! (guard-valid-threat-level guard-threat-level) ERR-GUARD-SCORE-OUT-OF-RANGE)
    (asserts! (is-some (map-get? guard-request-ledger { guard-request-id: guard-request-id })) ERR-GUARD-NOT-FOUND)
    (asserts! (is-none (map-get? guard-analysis-reports { guard-request-id: guard-request-id })) ERR-GUARD-ANALYSIS-EXISTS)

    ;; Store the report
    (map-set guard-analysis-reports
      { guard-request-id: guard-request-id }
      {
        guard-analyst:         tx-sender,
        guard-threat-level:    guard-threat-level,
        guard-findings-count:  guard-findings-count,
        guard-critical-count:  guard-critical-count,
        guard-high-count:      guard-high-count,
        guard-medium-count:    guard-medium-count,
        guard-low-count:       guard-low-count,
        guard-storage-link:    guard-storage-link,
        guard-completion-time: burn-block-height
      }
    )

    ;; Update the contract status to "completed"
    (map-set guard-request-ledger
      { guard-request-id: guard-request-id }
      (merge (unwrap-panic (map-get? guard-request-ledger { guard-request-id: guard-request-id }))
             { guard-status: "completed" })
    )

    ;; Increment global audit counter
    (var-set guard-total-analyses (+ (var-get guard-total-analyses) u1))

    (ok true)
  )
)

;; Contract submitter raises a dispute against an audit result
(define-public (guard-raise-challenge
    (guard-request-id uint)
    (guard-rationale (string-ascii 256)))
  (let (
    (entry (unwrap! (map-get? guard-request-ledger { guard-request-id: guard-request-id }) ERR-GUARD-NOT-FOUND))
  )
    ;; Only the original submitter can dispute
    (asserts! (is-eq tx-sender (get guard-requester entry)) ERR-GUARD-ACCESS-DENIED)
    ;; Audit must be completed to dispute
    (asserts! (is-eq (get guard-status entry) "completed") ERR-GUARD-STATUS-MISMATCH)

    (map-set guard-challenge-logs
      { guard-request-id: guard-request-id }
      {
        guard-challenger:      tx-sender,
        guard-rationale:       guard-rationale,
        guard-challenge-time:  burn-block-height
      }
    )

    ;; Update status to "disputed"
    (map-set guard-request-ledger
      { guard-request-id: guard-request-id }
      (merge entry { guard-status: "disputed" })
    )

    (ok true)
  )
)

;; Controller resolves a dispute (marks it back to "completed")
(define-public (guard-resolve-challenge (guard-request-id uint))
  (let (
    (entry (unwrap! (map-get? guard-request-ledger { guard-request-id: guard-request-id }) ERR-GUARD-NOT-FOUND))
  )
    (asserts! (is-guard-controller) ERR-GUARD-ACCESS-DENIED)
    (asserts! (is-eq (get guard-status entry) "disputed") ERR-GUARD-STATUS-MISMATCH)

    (map-set guard-request-ledger
      { guard-request-id: guard-request-id }
      (merge entry { guard-status: "completed" })
    )
    (ok true)
  )
)


;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

;; Get a contract's registry entry
(define-read-only (guard-get-request (guard-request-id uint))
  (map-get? guard-request-ledger { guard-request-id: guard-request-id })
)

;; Get the audit report for a contract
(define-read-only (guard-get-analysis (guard-request-id uint))
  (map-get? guard-analysis-reports { guard-request-id: guard-request-id })
)

;; Get dispute details for a contract
(define-read-only (guard-get-challenge (guard-request-id uint))
  (map-get? guard-challenge-logs { guard-request-id: guard-request-id })
)

;; Check if a principal is an approved auditor
(define-read-only (guard-verify-analyst (analyst principal))
  (default-to false (map-get? guard-verified-analysts analyst))
)

;; Get total number of contracts submitted
(define-read-only (guard-get-total-requests)
  (var-get guard-request-nonce)
)

;; Get total number of completed audits
(define-read-only (guard-get-total-analyses)
  (var-get guard-total-analyses)
)

;; Get threat level for a contract (returns none if not audited)
(define-read-only (guard-get-threat-level (guard-request-id uint))
  (match (map-get? guard-analysis-reports { guard-request-id: guard-request-id })
    report (some (get guard-threat-level report))
    none
  )
)