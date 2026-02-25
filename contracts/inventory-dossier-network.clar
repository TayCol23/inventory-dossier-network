;; inventory-encrypted-dossier-network

;; ========================================
;; CONSTANT DEFINITIONS - ADMINISTRATOR
;; ========================================
(define-constant SYSTEM_CONTROLLER tx-sender)

;; ========================================
;; ERROR CONSTANT REGISTRY
;; ========================================
(define-constant ERROR_NOT_FOUND (err u301))
(define-constant ERROR_DUPLICATE (err u302))
(define-constant ERROR_BAD_STRING (err u303))
(define-constant ERROR_BAD_INPUT (err u304))
(define-constant ERROR_NO_AUTH (err u305))
(define-constant ERROR_BAD_LOCATION (err u306))
(define-constant ERROR_FORBIDDEN (err u307))
(define-constant ERROR_NO_ACCESS (err u308))
(define-constant ERROR_BAD_CODE (err u309))
(define-constant ERROR_BAD_ADDRESS (err u310))
(define-constant ERROR_WATCH_EXISTS (err u311))
(define-constant ERROR_WATCH_MISSING (err u312))

;; ========================================
;; VARIABLE STORAGE - COUNTER
;; ========================================
(define-data-var record-counter uint u0)

;; ========================================
;; MAP STRUCTURES - DATA PERSISTENCE
;; ========================================

;; Primary data store for inventory records
(define-map inventory-ledger
  { record-key: uint }
  {
    item-label: (string-ascii 64),
    owner-address: principal,
    weight-units: uint,
    timestamp-created: uint,
    location-code: (string-ascii 32),
    description-field: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for read operations
(define-map access-control-list
  { record-key: uint, requester-address: principal }
  { 
    is-granted: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; User watchlist for tracking specific records
(define-map watchlist-registry
  { watcher-address: principal, watched-record: uint }
  {
    added-at-timestamp: uint,
    modified-at-timestamp: uint
  }
)

;; ========================================
;; UTILITY FUNCTIONS - PRIVATE HELPERS
;; ========================================

;; Validates that an address is not the zero principal
(define-private (validate-address (target-address principal))
  (not (is-eq target-address 'ST000000000000000000002AMW42H))
)

;; Checks if a single category tag meets length requirements
(define-private (validate-tag-element (tag-item (string-ascii 32)))
  (and 
    (> (len tag-item) u0)
    (< (len tag-item) u33)
  )
)

;; Validates entire category tag list structure
(define-private (validate-tag-list (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter validate-tag-element tag-array)) (len tag-array))
  )
)

;; Verifies record exists in ledger
(define-private (record-exists (record-key uint))
  (is-some (map-get? inventory-ledger { record-key: record-key }))
)

;; Checks if address owns the specified record
(define-private (is-record-owner (record-key uint) (check-address principal))
  (match (map-get? inventory-ledger { record-key: record-key })
    ledger-item (is-eq (get owner-address ledger-item) check-address)
    false
  )
)

;; Determines if address has access permission
(define-private (check-access-granted (record-key uint) (requester-address principal))
  (match (map-get? access-control-list { record-key: record-key, requester-address: requester-address })
    acl-entry (get is-granted acl-entry)
    false
  )
)

;; Verifies if record is in user watchlist
(define-private (is-on-watchlist (record-key uint) (watcher-address principal))
  (is-some (map-get? watchlist-registry { watcher-address: watcher-address, watched-record: record-key }))
)

;; ========================================
;; READ-ONLY QUERY INTERFACE
;; ========================================

;; Retrieves access permission status for record and address
(define-read-only (get-access-status (record-key uint) (requester-address principal))
  (ok (check-access-granted record-key requester-address))
)

;; ========================================
;; WRITE OPERATIONS - RECORD MANAGEMENT
;; ========================================

;; Creates new inventory record with full validation
(define-public (register-new-item (label (string-ascii 64)) (weight uint) (location (string-ascii 32)) 
                                   (description (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-key (+ (var-get record-counter) u1))
    )
    (asserts! (> (len label) u0) ERROR_BAD_STRING)
    (asserts! (< (len label) u65) ERROR_BAD_STRING)
    (asserts! (> (len description) u0) ERROR_BAD_STRING)
    (asserts! (< (len description) u129) ERROR_BAD_STRING)
    (asserts! (> weight u0) ERROR_BAD_INPUT)
    (asserts! (< weight u1000000000) ERROR_BAD_INPUT)
    (asserts! (> (len location) u0) ERROR_BAD_LOCATION)
    (asserts! (< (len location) u33) ERROR_BAD_LOCATION)
    (asserts! (validate-tag-list categories) ERROR_BAD_STRING)

    (map-insert inventory-ledger
      { record-key: next-key }
      {
        item-label: label,
        owner-address: tx-sender,
        weight-units: weight,
        timestamp-created: block-height,
        location-code: location,
        description-field: description,
        category-tags: categories
      }
    )

    (map-insert access-control-list
      { record-key: next-key, requester-address: tx-sender }
      { 
        is-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (var-set record-counter next-key)
    (ok next-key)
  )
)

;; Modifies existing record metadata
(define-public (modify-item-data (record-key uint) (new-label (string-ascii 64)) (new-weight uint) 
                                  (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                  (new-categories (list 10 (string-ascii 32))))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (is-eq (get owner-address ledger-item) tx-sender) ERROR_NO_AUTH)
    (asserts! (> (len new-label) u0) ERROR_BAD_STRING)
    (asserts! (< (len new-label) u65) ERROR_BAD_STRING)
    (asserts! (> (len new-description) u0) ERROR_BAD_STRING)
    (asserts! (< (len new-description) u129) ERROR_BAD_STRING)
    (asserts! (> new-weight u0) ERROR_BAD_INPUT)
    (asserts! (< new-weight u1000000000) ERROR_BAD_INPUT)
    (asserts! (> (len new-location) u0) ERROR_BAD_LOCATION)
    (asserts! (< (len new-location) u33) ERROR_BAD_LOCATION)
    (asserts! (validate-tag-list new-categories) ERROR_BAD_STRING)

    (map-set inventory-ledger
      { record-key: record-key }
      (merge ledger-item { 
        item-label: new-label, 
        weight-units: new-weight, 
        location-code: new-location, 
        description-field: new-description, 
        category-tags: new-categories 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS CONTROL OPERATIONS
;; ========================================

;; Grants read access to another address
(define-public (grant-access-rights (record-key uint) (requester-address principal))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-key tx-sender) ERROR_NO_AUTH)
    (asserts! (not (is-eq requester-address tx-sender)) ERROR_BAD_CODE)

    (map-set access-control-list
      { record-key: record-key, requester-address: requester-address }
      { 
        is-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revokes read access from address
(define-public (revoke-access-rights (record-key uint) (requester-address principal))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
      (acl-entry (unwrap! (map-get? access-control-list { record-key: record-key, requester-address: requester-address }) ERROR_NO_AUTH))
    )
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-key tx-sender) ERROR_NO_AUTH)
    (asserts! (not (is-eq requester-address tx-sender)) ERROR_BAD_CODE)

    (map-delete access-control-list { record-key: record-key, requester-address: requester-address })

    (if (is-on-watchlist record-key requester-address)
      (map-delete watchlist-registry { watcher-address: requester-address, watched-record: record-key })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER FUNCTIONS
;; ========================================

;; Transfers ownership to new address
(define-public (transfer-ownership (record-key uint) (new-owner-address principal))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-key tx-sender) ERROR_NO_AUTH)
    (asserts! (not (is-eq new-owner-address tx-sender)) ERROR_BAD_CODE)
    (asserts! (validate-address new-owner-address) ERROR_BAD_ADDRESS)

    (map-set inventory-ledger
      { record-key: record-key }
      (merge ledger-item { owner-address: new-owner-address })
    )

    (map-set access-control-list
      { record-key: record-key, requester-address: new-owner-address }
      {
        is-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE CAPABILITY
;; ========================================

;; Admin function to forcibly transfer ownership
(define-public (admin-force-transfer (record-key uint) (new-owner-address principal) (reason-text (string-ascii 64)))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_CONTROLLER) ERROR_NO_AUTH)
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (validate-address new-owner-address) ERROR_BAD_ADDRESS)
    (asserts! (> (len reason-text) u0) ERROR_BAD_STRING)
    (asserts! (< (len reason-text) u65) ERROR_BAD_STRING)
    (asserts! (not (is-eq new-owner-address (get owner-address ledger-item))) ERROR_BAD_CODE)

    (map-set inventory-ledger
      { record-key: record-key }
      (merge ledger-item { owner-address: new-owner-address })
    )

    (map-set access-control-list
      { record-key: record-key, requester-address: new-owner-address }
      {
        is-granted: true,
        granted-by: SYSTEM_CONTROLLER,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION SYSTEM
;; ========================================

;; Validates record data integrity
(define-public (verify-record-integrity (record-key uint))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
      (owner-acl (map-get? access-control-list { record-key: record-key, requester-address: (get owner-address ledger-item) }))
    )
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (is-record-owner record-key tx-sender) ERROR_NO_AUTH)
    (asserts! (is-some owner-acl) ERROR_NO_ACCESS)
    (asserts! (and (> (len (get item-label ledger-item)) u0) (< (len (get item-label ledger-item)) u65)) ERROR_BAD_STRING)
    (asserts! (and (> (get weight-units ledger-item) u0) (< (get weight-units ledger-item) u1000000000)) ERROR_BAD_INPUT)
    (asserts! (and (> (len (get location-code ledger-item)) u0) (< (len (get location-code ledger-item)) u33)) ERROR_BAD_LOCATION)
    (asserts! (and (> (len (get description-field ledger-item)) u0) (< (len (get description-field ledger-item)) u129)) ERROR_BAD_STRING)
    (asserts! (validate-tag-list (get category-tags ledger-item)) ERROR_BAD_STRING)

    (ok true)
  )
)

;; ========================================
;; AUDIT LOG GENERATION
;; ========================================

;; Records interaction event for auditing
(define-public (log-interaction-event (record-key uint) (event-type (string-ascii 32)) (event-notes (string-ascii 96)))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
    )
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (check-access-granted record-key tx-sender) ERROR_NO_ACCESS)
    (asserts! (> (len event-type) u0) ERROR_BAD_STRING)
    (asserts! (< (len event-type) u33) ERROR_BAD_STRING)
    (asserts! (> (len event-notes) u0) ERROR_BAD_STRING)
    (asserts! (< (len event-notes) u97) ERROR_BAD_STRING)

    (map-set access-control-list
      { record-key: record-key, requester-address: tx-sender }
      { 
        is-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; MULTI-STEP AUTHENTICATION
;; ========================================

;; Performs secondary authentication check
(define-public (authenticate-with-token (record-key uint) (verification-token uint) (operation-name (string-ascii 32)))
  (let
    (
      (ledger-item (unwrap! (map-get? inventory-ledger { record-key: record-key }) ERROR_NOT_FOUND))
      (acl-entry (unwrap! (map-get? access-control-list { record-key: record-key, requester-address: tx-sender }) ERROR_NO_ACCESS))
      (hash-result (+ record-key block-height (get weight-units ledger-item)))
    )
    (asserts! (record-exists record-key) ERROR_NOT_FOUND)
    (asserts! (check-access-granted record-key tx-sender) ERROR_NO_ACCESS)
    (asserts! (> (len operation-name) u0) ERROR_BAD_STRING)
    (asserts! (< (len operation-name) u33) ERROR_BAD_STRING)
    (asserts! (> verification-token u0) ERROR_BAD_CODE)
    (asserts! (is-eq (mod hash-result u1000) (mod verification-token u1000)) ERROR_BAD_CODE)

    (map-set access-control-list
      { record-key: record-key, requester-address: tx-sender }
      (merge acl-entry { granted-at-block: block-height })
    )

    (ok hash-result)
  )
)

