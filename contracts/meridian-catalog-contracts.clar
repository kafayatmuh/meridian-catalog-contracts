;; meridian-catalog-node - Principal reference point for cataloging
;; Operation failure constants
(define-constant ERR_ITEM_MISSING (err u401))
(define-constant ERR_ITEM_DUPLICATE (err u402))
(define-constant ERR_BAD_IDENTIFIER (err u403))
(define-constant ERR_BAD_QUANTITY (err u404))
(define-constant ERR_ACCESS_DENIED (err u405))
(define-constant ERR_BAD_ORIGIN (err u406))
(define-constant ERR_FORBIDDEN_ACTION (err u407))
(define-constant ERR_NO_ACCESS (err u408))
(define-constant ERR_BAD_CODE (err u409))
(define-constant ERR_BAD_PRINCIPAL (err u410))
(define-constant ERR_TRACKING_ACTIVE (err u411))
(define-constant ERR_TRACKING_INACTIVE (err u412))

;; System controller principal
(define-constant SYSTEM_CONTROLLER tx-sender)

;; Global item counter variable
(define-data-var total-item-count uint u0)

;; Primary item repository storage
(define-map item-repository
  { item-id: uint }
  {
    identifier-string: (string-ascii 64),
    owner-principal: principal,
    quantity-amount: uint,
    block-created: uint,
    origin-descriptor: (string-ascii 32),
    descriptor-info: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Access control registry mapping
(define-map access-control-registry
  { item-id: uint, authorized-principal: principal }
  { 
    has-access: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

;; Owner tracking configuration map
(define-map tracking-configuration
  { owner-principal: principal, item-id: uint }
  {
    tracking-started: uint,
    tracking-modified: uint
  }
)

;; Verify if item record exists
(define-private (item-record-exists? (item-id uint))
  (is-some (map-get? item-repository { item-id: item-id }))
)

;; Verify owner authority for item
(define-private (is-item-owner? (item-id uint) (principal-addr principal))
  (match (map-get? item-repository { item-id: item-id })
    item-info (is-eq (get owner-principal item-info) principal-addr)
    false
  )
)

;; Validate principal address format
(define-private (valid-principal-format? (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Verify access authorization
(define-private (has-access-rights? (item-id uint) (principal-addr principal))
  (match (map-get? access-control-registry { item-id: item-id, authorized-principal: principal-addr })
    access-info (get has-access access-info)
    false
  )
)

;; Check if tracking is enabled
(define-private (tracking-enabled? (item-id uint) (owner-addr principal))
  (is-some (map-get? tracking-configuration { owner-principal: owner-addr, item-id: item-id }))
)

;; Extract quantity from item record
(define-private (extract-item-quantity (item-id uint))
  (default-to u0 
    (get quantity-amount 
      (map-get? item-repository { item-id: item-id })
    )
  )
)

;; Validate single tag element
(define-private (validate-tag-element (tag-string (string-ascii 32)))
  (and 
    (> (len tag-string) u0)
    (< (len tag-string) u33)
  )
)

;; Validate complete tag collection
(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-tag-element tag-list)) (len tag-list))
  )
)

;; Establish new item in repository
(define-public (establish-item-record (identifier (string-ascii 64)) (quantity uint) (origin (string-ascii 32)) 
                                      (descriptor (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-item-id (+ (var-get total-item-count) u1))
    )
    (asserts! (> (len identifier) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len identifier) u65) ERR_BAD_IDENTIFIER)
    (asserts! (> quantity u0) ERR_BAD_QUANTITY)
    (asserts! (< quantity u1000000000) ERR_BAD_QUANTITY)
    (asserts! (> (len origin) u0) ERR_BAD_ORIGIN)
    (asserts! (< (len origin) u33) ERR_BAD_ORIGIN)
    (asserts! (> (len descriptor) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len descriptor) u129) ERR_BAD_IDENTIFIER)
    (asserts! (validate-tag-collection tags) ERR_BAD_IDENTIFIER)

    (map-insert item-repository
      { item-id: new-item-id }
      {
        identifier-string: identifier,
        owner-principal: tx-sender,
        quantity-amount: quantity,
        block-created: block-height,
        origin-descriptor: origin,
        descriptor-info: descriptor,
        tag-collection: tags
      }
    )

    (map-insert access-control-registry
      { item-id: new-item-id, authorized-principal: tx-sender }
      { 
        has-access: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set total-item-count new-item-id)
    (ok new-item-id)
  )
)

;; Modify item repository data
(define-public (modify-item-data (item-id uint) (new-identifier (string-ascii 64)) (new-quantity uint) 
                                 (new-origin (string-ascii 32)) (new-descriptor (string-ascii 128)) 
                                 (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (item-info (unwrap! (map-get? item-repository { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-record-exists? item-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-principal item-info) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len new-identifier) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len new-identifier) u65) ERR_BAD_IDENTIFIER)
    (asserts! (> new-quantity u0) ERR_BAD_QUANTITY)
    (asserts! (< new-quantity u1000000000) ERR_BAD_QUANTITY)
    (asserts! (> (len new-origin) u0) ERR_BAD_ORIGIN)
    (asserts! (< (len new-origin) u33) ERR_BAD_ORIGIN)
    (asserts! (> (len new-descriptor) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len new-descriptor) u129) ERR_BAD_IDENTIFIER)
    (asserts! (validate-tag-collection new-tags) ERR_BAD_IDENTIFIER)

    (map-set item-repository
      { item-id: item-id }
      (merge item-info { 
        identifier-string: new-identifier, 
        quantity-amount: new-quantity, 
        origin-descriptor: new-origin, 
        descriptor-info: new-descriptor, 
        tag-collection: new-tags 
      })
    )
    (ok true)
  )
)

;; Execute verification protocol
(define-public (execute-verification-protocol (item-id uint) (verification-code uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (item-info (unwrap! (map-get? item-repository { item-id: item-id }) ERR_ITEM_MISSING))
      (access-info (unwrap! (map-get? access-control-registry { item-id: item-id, authorized-principal: tx-sender }) ERR_NO_ACCESS))
      (computed-hash (+ item-id block-height (get quantity-amount item-info)))
    )
    (asserts! (item-record-exists? item-id) ERR_ITEM_MISSING)
    (asserts! (has-access-rights? item-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len operation-descriptor) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len operation-descriptor) u33) ERR_BAD_IDENTIFIER)
    (asserts! (> verification-code u0) ERR_BAD_CODE)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_BAD_CODE)

    (map-set access-control-registry
      { item-id: item-id, authorized-principal: tx-sender }
      (merge access-info { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

;; Generate audit trail entry
(define-public (generate-audit-entry (item-id uint) (audit-category (string-ascii 32)) (audit-description (string-ascii 96)))
  (let
    (
      (item-info (unwrap! (map-get? item-repository { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-record-exists? item-id) ERR_ITEM_MISSING)
    (asserts! (has-access-rights? item-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len audit-category) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len audit-category) u33) ERR_BAD_IDENTIFIER)
    (asserts! (> (len audit-description) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len audit-description) u97) ERR_BAD_IDENTIFIER)

    (map-set access-control-registry
      { item-id: item-id, authorized-principal: tx-sender }
      { 
        has-access: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; Perform integrity validation
(define-public (perform-integrity-validation (item-id uint))
  (let
    (
      (item-info (unwrap! (map-get? item-repository { item-id: item-id }) ERR_ITEM_MISSING))
      (owner-access (map-get? access-control-registry { item-id: item-id, authorized-principal: (get owner-principal item-info) }))
    )
    (asserts! (item-record-exists? item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner? item-id tx-sender) ERR_ACCESS_DENIED)

    (asserts! (is-some owner-access) ERR_NO_ACCESS)
    (asserts! (and (> (len (get identifier-string item-info)) u0) (< (len (get identifier-string item-info)) u65)) ERR_BAD_IDENTIFIER)
    (asserts! (and (> (get quantity-amount item-info) u0) (< (get quantity-amount item-info) u1000000000)) ERR_BAD_QUANTITY)
    (asserts! (and (> (len (get origin-descriptor item-info)) u0) (< (len (get origin-descriptor item-info)) u33)) ERR_BAD_ORIGIN)
    (asserts! (and (> (len (get descriptor-info item-info)) u0) (< (len (get descriptor-info item-info)) u129)) ERR_BAD_IDENTIFIER)
    (asserts! (validate-tag-collection (get tag-collection item-info)) ERR_BAD_IDENTIFIER)

    (ok true)
  )
)

;; Transfer ownership to new principal
(define-public (transfer-item-ownership (item-id uint) (new-owner-principal principal))
  (let
    (
      (item-info (unwrap! (map-get? item-repository { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-record-exists? item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner? item-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq new-owner-principal tx-sender)) ERR_BAD_CODE)
    (asserts! (valid-principal-format? new-owner-principal) ERR_BAD_PRINCIPAL)

    (map-set item-repository
      { item-id: item-id }
      (merge item-info { owner-principal: new-owner-principal })
    )

    (map-set access-control-registry
      { item-id: item-id, authorized-principal: new-owner-principal }
      {
        has-access: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke access authorization
(define-public (revoke-access-authorization (item-id uint) (principal-addr principal))
  (let
    (
      (item-info (unwrap! (map-get? item-repository { item-id: item-id }) ERR_ITEM_MISSING))
      (access-info (unwrap! (map-get? access-control-registry { item-id: item-id, authorized-principal: principal-addr }) ERR_ACCESS_DENIED))
    )
    (asserts! (item-record-exists? item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner? item-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq principal-addr tx-sender)) ERR_BAD_CODE)

    (map-delete access-control-registry { item-id: item-id, authorized-principal: principal-addr })
    (if (tracking-enabled? item-id principal-addr)
      (map-delete tracking-configuration { owner-principal: principal-addr, item-id: item-id })
      true
    )
    (ok true)
  )
)

;; Query access authorization status
(define-read-only (query-access-status (item-id uint) (principal-addr principal))
  (ok (has-access-rights? item-id principal-addr))
)

;; System controller emergency override
(define-public (controller-emergency-override (item-id uint) (new-owner-principal principal) (justification (string-ascii 64)))
  (let
    (
      (item-info (unwrap! (map-get? item-repository { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender SYSTEM_CONTROLLER) ERR_ACCESS_DENIED)
    (asserts! (item-record-exists? item-id) ERR_ITEM_MISSING)
    (asserts! (valid-principal-format? new-owner-principal) ERR_BAD_PRINCIPAL)
    (asserts! (> (len justification) u0) ERR_BAD_IDENTIFIER)
    (asserts! (< (len justification) u65) ERR_BAD_IDENTIFIER)
    (asserts! (not (is-eq new-owner-principal (get owner-principal item-info))) ERR_BAD_CODE)

    (map-set item-repository
      { item-id: item-id }
      (merge item-info { owner-principal: new-owner-principal })
    )

    (map-set access-control-registry
      { item-id: item-id, authorized-principal: new-owner-principal }
      {
        has-access: true,
        authorized-by: SYSTEM_CONTROLLER,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

