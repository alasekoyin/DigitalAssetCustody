;; vault-controller
;; Manages secure storage of digital assets with multi-signature requirements
;; Provides institutional-grade custody with enhanced security controls

;; constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-invalid-amount (err u102))
(define-constant err-insufficient-balance (err u103))
(define-constant err-asset-not-found (err u104))
(define-constant err-invalid-signatures (err u105))
(define-constant err-already-signed (err u106))
(define-constant err-transaction-not-found (err u107))
(define-constant err-transaction-executed (err u108))
(define-constant min-signatures-required u2)

;; data maps and vars
(define-map asset-balances 
    { asset-id: (string-ascii 32) } 
    { balance: uint, owner: principal, created-at: uint }
)

(define-map authorized-signers 
    principal 
    { active: bool, added-at: uint, role: (string-ascii 20) }
)

(define-map pending-transactions 
    uint 
    { 
        tx-type: (string-ascii 20),
        asset-id: (string-ascii 32),
        amount: uint,
        recipient: principal,
        created-by: principal,
        created-at: uint,
        executed: bool,
        signatures-count: uint
    }
)

(define-map transaction-signatures 
    { tx-id: uint, signer: principal } 
    { signed-at: uint, signature-hash: (buff 32) }
)

(define-data-var next-transaction-id uint u1)
(define-data-var total-assets-count uint u0)
(define-data-var total-signers-count uint u0)

;; Initialize contract owner as first authorized signer
(map-set authorized-signers contract-owner {
    active: true,
    added-at: stacks-block-height,
    role: "admin"
})
(var-set total-signers-count u1)

;; private functions
(define-private (is-authorized (user principal))
    (match (map-get? authorized-signers user)
        signer-data (get active signer-data)
        false
    )
)

(define-private (get-asset-balance (asset-id (string-ascii 32)))
    (match (map-get? asset-balances { asset-id: asset-id })
        asset-data (get balance asset-data)
        u0
    )
)

(define-private (has-sufficient-signatures (tx-id uint))
    (match (map-get? pending-transactions tx-id)
        tx-data (>= (get signatures-count tx-data) min-signatures-required)
        false
    )
)

(define-private (increment-transaction-id)
    (let ((current-id (var-get next-transaction-id)))
        (var-set next-transaction-id (+ current-id u1))
        current-id
    )
)

(define-private (generate-signature-hash (tx-id uint) (signer principal))
    (sha256 (concat 
        (unwrap-panic (to-consensus-buff? tx-id))
        (concat 
            (unwrap-panic (to-consensus-buff? signer))
            (unwrap-panic (to-consensus-buff? stacks-block-height))
        )
    ))
)

;; public functions
(define-public (add-authorized-signer (new-signer principal) (role (string-ascii 20)))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (not (is-authorized new-signer)) err-not-authorized)
        (map-set authorized-signers new-signer {
            active: true,
            added-at: stacks-block-height,
            role: role
        })
        (var-set total-signers-count (+ (var-get total-signers-count) u1))
        (ok true)
    )
)

(define-public (remove-authorized-signer (signer principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (not (is-eq signer contract-owner)) err-not-authorized)
        (asserts! (is-authorized signer) err-not-authorized)
        (map-set authorized-signers signer {
            active: false,
            added-at: stacks-block-height,
            role: "removed"
        })
        (var-set total-signers-count (- (var-get total-signers-count) u1))
        (ok true)
    )
)

(define-public (deposit-asset (asset-id (string-ascii 32)) (amount uint))
    (begin
        (asserts! (is-authorized tx-sender) err-not-authorized)
        (asserts! (> amount u0) err-invalid-amount)
        (let ((current-balance (get-asset-balance asset-id)))
            (map-set asset-balances 
                { asset-id: asset-id } 
                { 
                    balance: (+ current-balance amount),
                    owner: tx-sender,
                    created-at: stacks-block-height
                }
            )
            (if (is-eq current-balance u0)
                (var-set total-assets-count (+ (var-get total-assets-count) u1))
                true
            )
            (ok amount)
        )
    )
)

(define-public (create-withdrawal-request (asset-id (string-ascii 32)) (amount uint) (recipient principal))
    (let ((tx-id (increment-transaction-id))
          (current-balance (get-asset-balance asset-id)))
        (asserts! (is-authorized tx-sender) err-not-authorized)
        (asserts! (> amount u0) err-invalid-amount)
        (asserts! (>= current-balance amount) err-insufficient-balance)
        (map-set pending-transactions tx-id {
            tx-type: "withdrawal",
            asset-id: asset-id,
            amount: amount,
            recipient: recipient,
            created-by: tx-sender,
            created-at: stacks-block-height,
            executed: false,
            signatures-count: u0
        })
        (ok tx-id)
    )
)

(define-public (sign-transaction (tx-id uint))
    (begin
        (asserts! (is-authorized tx-sender) err-not-authorized)
        (match (map-get? pending-transactions tx-id)
            tx-data (begin
                (asserts! (not (get executed tx-data)) err-transaction-executed)
                (asserts! (is-none (map-get? transaction-signatures { tx-id: tx-id, signer: tx-sender }))
                    err-already-signed)
                (let ((signature-hash (generate-signature-hash tx-id tx-sender)))
                    (map-set transaction-signatures 
                        { tx-id: tx-id, signer: tx-sender }
                        { signed-at: stacks-block-height, signature-hash: signature-hash }
                    )
                    (map-set pending-transactions tx-id 
                        (merge tx-data { signatures-count: (+ (get signatures-count tx-data) u1) })
                    )
                    (ok signature-hash)
                )
            )
            err-transaction-not-found
        )
    )
)

(define-public (execute-withdrawal (tx-id uint))
    (match (map-get? pending-transactions tx-id)
        tx-data (begin
            (asserts! (not (get executed tx-data)) err-transaction-executed)
            (asserts! (has-sufficient-signatures tx-id) err-invalid-signatures)
            (let ((asset-id (get asset-id tx-data))
                  (amount (get amount tx-data))
                  (recipient (get recipient tx-data))
                  (current-balance (get-asset-balance asset-id)))
                (asserts! (>= current-balance amount) err-insufficient-balance)
                (map-set asset-balances 
                    { asset-id: asset-id }
                    { 
                        balance: (- current-balance amount),
                        owner: (get owner (unwrap-panic (map-get? asset-balances { asset-id: asset-id }))),
                        created-at: stacks-block-height
                    }
                )
                (map-set pending-transactions tx-id 
                    (merge tx-data { executed: true })
                )
                (ok { asset-id: asset-id, amount: amount, recipient: recipient })
            )
        )
        err-transaction-not-found
    )
)

;; read-only functions
(define-read-only (get-asset-info (asset-id (string-ascii 32)))
    (map-get? asset-balances { asset-id: asset-id })
)

(define-read-only (get-signer-info (signer principal))
    (map-get? authorized-signers signer)
)

(define-read-only (get-transaction-info (tx-id uint))
    (map-get? pending-transactions tx-id)
)

(define-read-only (get-transaction-signature (tx-id uint) (signer principal))
    (map-get? transaction-signatures { tx-id: tx-id, signer: signer })
)

(define-read-only (get-contract-stats)
    {
        total-assets: (var-get total-assets-count),
        total-signers: (var-get total-signers-count),
        next-tx-id: (var-get next-transaction-id),
        min-signatures: min-signatures-required
    }
)
