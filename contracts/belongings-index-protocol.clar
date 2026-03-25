;; belongings-index-service


(define-map asset-registry
  { entry-identifier: uint }
  {
    asset-label: (string-ascii 64),
    proprietor-principal: principal,
    weight-metric: uint,
    block-registered: uint,
    origin-descriptor: (string-ascii 32),
    metadata-note: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

(define-map permission-matrix
  { entry-identifier: uint, accessor-principal: principal }
  {
    access-granted: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

(define-map preference-tracker
  { accessor-principal: principal, entry-identifier: uint }
  {
    preference-added-block: uint,
    preference-modified-block: uint
  }
)

(define-constant ERR_ENTRY_NOT_FOUND (err u301))
(define-constant ERR_ENTRY_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_NAME (err u303))
(define-constant ERR_INVALID_MASS (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_INVALID_SOURCE (err u306))
(define-constant ERR_FORBIDDEN_ACTION (err u307))
(define-constant ERR_VIEW_DENIED (err u308))
(define-constant ERR_SECURITY_VIOLATION (err u309))
(define-constant ERR_INVALID_OWNER (err u310))
(define-constant ERR_WISHLIST_DUPLICATE (err u311))
(define-constant ERR_WISHLIST_NOT_FOUND (err u312))

(define-constant ADMIN_PRINCIPAL tx-sender)

(define-data-var registry-index uint u0)


(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

(define-private (verify-entry-presence (entry-id uint))
  (is-some (map-get? asset-registry { entry-identifier: entry-id }))
)

(define-private (confirm-proprietor-status (entry-id uint) (principal-addr principal))
  (match (map-get? asset-registry { entry-identifier: entry-id })
    asset-data (is-eq (get proprietor-principal asset-data) principal-addr)
    false
  )
)

(define-private (validate-principal-address (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

(define-private (verify-access-privilege (entry-id uint) (principal-addr principal))
  (match (map-get? permission-matrix { entry-identifier: entry-id, accessor-principal: principal-addr })
    permission-data (get access-granted permission-data)
    false
  )
)

(define-private (check-preference-existence (entry-id uint) (principal-addr principal))
  (is-some (map-get? preference-tracker { accessor-principal: principal-addr, entry-identifier: entry-id }))
)

(define-private (retrieve-weight-metric (entry-id uint))
  (default-to u0 
    (get weight-metric 
      (map-get? asset-registry { entry-identifier: entry-id })
    )
  )
)

(define-public (register-new-asset (label (string-ascii 64)) (weight uint) (origin (string-ascii 32)) 
                                (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-identifier (+ (var-get registry-index) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_NAME)
    (asserts! (< (len label) u65) ERR_INVALID_NAME)
    (asserts! (> weight u0) ERR_INVALID_MASS)
    (asserts! (< weight u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len origin) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len origin) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len metadata) u0) ERR_INVALID_NAME)
    (asserts! (< (len metadata) u129) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection tags) ERR_INVALID_NAME)

    (map-insert asset-registry
      { entry-identifier: next-identifier }
      {
        asset-label: label,
        proprietor-principal: tx-sender,
        weight-metric: weight,
        block-registered: block-height,
        origin-descriptor: origin,
        metadata-note: metadata,
        classification-tags: tags
      }
    )

    (map-insert permission-matrix
      { entry-identifier: next-identifier, accessor-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set registry-index next-identifier)
    (ok next-identifier)
  )
)

(define-public (modify-asset-properties (entry-id uint) (label (string-ascii 64)) (weight uint) 
                                    (origin (string-ascii 32)) (metadata (string-ascii 128)) 
                                    (tags (list 10 (string-ascii 32))))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get proprietor-principal asset-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len label) u0) ERR_INVALID_NAME)
    (asserts! (< (len label) u65) ERR_INVALID_NAME)
    (asserts! (> weight u0) ERR_INVALID_MASS)
    (asserts! (< weight u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len origin) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len origin) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len metadata) u0) ERR_INVALID_NAME)
    (asserts! (< (len metadata) u129) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection tags) ERR_INVALID_NAME)

    (map-set asset-registry
      { entry-identifier: entry-id }
      (merge asset-data { 
        asset-label: label, 
        weight-metric: weight, 
        origin-descriptor: origin, 
        metadata-note: metadata, 
        classification-tags: tags 
      })
    )
    (ok true)
  )
)

(define-public (delegate-asset-control (entry-id uint) (successor-principal principal))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (confirm-proprietor-status entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq successor-principal tx-sender)) ERR_SECURITY_VIOLATION)
    (asserts! (validate-principal-address successor-principal) ERR_INVALID_OWNER)

    (map-set asset-registry
      { entry-identifier: entry-id }
      (merge asset-data { proprietor-principal: successor-principal })
    )

    (map-set permission-matrix
      { entry-identifier: entry-id, accessor-principal: successor-principal }
      {
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (purge-asset-entry (entry-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get proprietor-principal asset-data) tx-sender) ERR_UNAUTHORIZED)

    (map-delete asset-registry { entry-identifier: entry-id })
    (ok true)
  )
)

(define-public (authorize-viewer-access (entry-id uint) (viewer-principal principal))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (confirm-proprietor-status entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer-principal tx-sender)) ERR_SECURITY_VIOLATION)

    (map-set permission-matrix
      { entry-identifier: entry-id, accessor-principal: viewer-principal }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (withdraw-viewer-access (entry-id uint) (viewer-principal principal))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
      (permission-data (unwrap! (map-get? permission-matrix { entry-identifier: entry-id, accessor-principal: viewer-principal }) ERR_UNAUTHORIZED))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (confirm-proprietor-status entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer-principal tx-sender)) ERR_SECURITY_VIOLATION)

    (map-delete permission-matrix { entry-identifier: entry-id, accessor-principal: viewer-principal })
    (if (check-preference-existence entry-id viewer-principal)
      (map-delete preference-tracker { accessor-principal: viewer-principal, entry-identifier: entry-id })
      true
    )
    (ok true)
  )
)

(define-public (revoke-all-viewer-permissions (entry-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (confirm-proprietor-status entry-id tx-sender) ERR_UNAUTHORIZED)

    (map-set permission-matrix
      { entry-identifier: entry-id, accessor-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (append-to-preference-list (entry-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-access-privilege entry-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (not (check-preference-existence entry-id tx-sender)) ERR_WISHLIST_DUPLICATE)

    (map-insert preference-tracker
      { accessor-principal: tx-sender, entry-identifier: entry-id }
      {
        preference-added-block: block-height,
        preference-modified-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-preference-list (entry-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (check-preference-existence entry-id tx-sender) ERR_WISHLIST_NOT_FOUND)

    (map-delete preference-tracker { accessor-principal: tx-sender, entry-identifier: entry-id })
    (ok true)
  )
)

(define-public (execute-layered-verification (entry-id uint) (verification-code uint) (operation-category (string-ascii 32)))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
      (permission-data (unwrap! (map-get? permission-matrix { entry-identifier: entry-id, accessor-principal: tx-sender }) ERR_VIEW_DENIED))
      (computed-hash (+ entry-id block-height (get weight-metric asset-data)))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-access-privilege entry-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len operation-category) u0) ERR_INVALID_NAME)
    (asserts! (< (len operation-category) u33) ERR_INVALID_NAME)
    (asserts! (> verification-code u0) ERR_SECURITY_VIOLATION)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_SECURITY_VIOLATION)

    (map-set permission-matrix
      { entry-identifier: entry-id, accessor-principal: tx-sender }
      (merge permission-data { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (generate-activity-record (entry-id uint) (record-type (string-ascii 32)) (record-content (string-ascii 96)))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-access-privilege entry-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len record-type) u0) ERR_INVALID_NAME)
    (asserts! (< (len record-type) u33) ERR_INVALID_NAME)
    (asserts! (> (len record-content) u0) ERR_INVALID_NAME)
    (asserts! (< (len record-content) u97) ERR_INVALID_NAME)

    (map-set permission-matrix
      { entry-identifier: entry-id, accessor-principal: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-asset-consistency (entry-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
      (proprietor-permission (map-get? permission-matrix { entry-identifier: entry-id, accessor-principal: (get proprietor-principal asset-data) }))
    )
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (confirm-proprietor-status entry-id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some proprietor-permission) ERR_VIEW_DENIED)
    (asserts! (and (> (len (get asset-label asset-data)) u0) (< (len (get asset-label asset-data)) u65)) ERR_INVALID_NAME)
    (asserts! (and (> (get weight-metric asset-data) u0) (< (get weight-metric asset-data) u1000000000)) ERR_INVALID_MASS)
    (asserts! (and (> (len (get origin-descriptor asset-data)) u0) (< (len (get origin-descriptor asset-data)) u33)) ERR_INVALID_SOURCE)
    (asserts! (and (> (len (get metadata-note asset-data)) u0) (< (len (get metadata-note asset-data)) u129)) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection (get classification-tags asset-data)) ERR_INVALID_NAME)

    (ok true)
  )
)

(define-public (execute-emergency-transfer (entry-id uint) (successor-principal principal) (transfer-rationale (string-ascii 64)))
  (let
    (
      (asset-data (unwrap! (map-get? asset-registry { entry-identifier: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender ADMIN_PRINCIPAL) ERR_UNAUTHORIZED)
    (asserts! (verify-entry-presence entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (validate-principal-address successor-principal) ERR_INVALID_OWNER)
    (asserts! (> (len transfer-rationale) u0) ERR_INVALID_NAME)
    (asserts! (< (len transfer-rationale) u65) ERR_INVALID_NAME)
    (asserts! (not (is-eq successor-principal (get proprietor-principal asset-data))) ERR_SECURITY_VIOLATION)

    (map-set asset-registry
      { entry-identifier: entry-id }
      (merge asset-data { proprietor-principal: successor-principal })
    )

    (map-set permission-matrix
      { entry-identifier: entry-id, accessor-principal: successor-principal }
      {
        access-granted: true,
        authorized-by: ADMIN_PRINCIPAL,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

