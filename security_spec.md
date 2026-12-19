# Security Specification — APP CLOUDE Admin Panel & Site Customizer

## 1. Data Invariants
1. Public website visitors (unauthenticated) may **read** public site configuration (`siteConfig/theme`, `siteConfig/hero`, `siteConfig/about`, `siteConfig/contact`) and public content collections (`services`, `products`, `process`, `articles`) so the live site renders the owner's customized design.
2. Only a verified **Admin** (`request.auth != null && request.auth.token.email_verified == true && (request.auth.token.email == 'mohinkhan59127@gmail.com' || exists(/databases/$(database)/documents/admins/$(request.auth.uid)))`) may create, update, or delete any site configuration, service, product, process step, or article.
3. No user may self-assign admin privileges in `/admins/{adminUid}`; only an existing verified admin can write `/admins/{adminUid}`.
4. Every document write enforces exact allowed keys (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update), strict type checks, string `.size()` bounds, hex color regex validation (`^#[0-9a-fA-F]{6}$`), URL protocol safety (`https://`, `mailto:`, or root-relative `/`), and server timestamp integrity (`updatedAt == request.time`).
5. Every single-document operation validates the document ID with `isValidId()` (`^[a-zA-Z0-9_\\-]+$`, max 128 chars).

## 2. The "Dirty Dozen" Attack Payloads (All MUST Return PERMISSION_DENIED)
1. **Unauthenticated Theme Hijack**: Anonymous `setDoc('/siteConfig/theme', { bgColor: '#ff0000', ... })`.
2. **Non-Admin Signed-In Write**: Authenticated user `other@example.com` attempting `updateDoc('/siteConfig/hero', { headline: 'Hacked' })`.
3. **Unverified Admin Email Spoof**: Signed-in user with `email: 'mohinkhan59127@gmail.com'` and `email_verified: false` attempting `setDoc('/siteConfig/theme', ...)`.
4. **Self-Privilege Escalation**: Non-admin attempting `setDoc('/admins/{ownUid}', { role: 'admin', createdAt: serverTimestamp() })`.
5. **Shadow Ghost Field Injection**: Admin sending `setDoc('/siteConfig/theme', { ...validTheme, isSuperAdmin: true })`.
6. **Invalid Hex Color Poisoning**: Admin setting `accentColor: 'javascript:alert(1)'`.
7. **Invalid Brand Icon Enum**: Admin setting `brandIcon: '<script>'`.
8. **XSS URL Injection**: Admin setting `whatsappUrl: 'javascript:alert(1)'` or `heroImageUrl: 'data:text/html,...'`.
9. **Denial-of-Wallet Oversized String**: Admin sending `contentBody` of length `50000` on `/articles/a1`.
10. **ID Poisoning Attack**: Admin sending `setDoc('/services/bad$id/../../../x', ...)`.
11. **Forged Client Timestamp**: Admin sending `updatedAt: new Date('2099-01-01')` instead of `request.time`.
12. **Blanket Admin Collection Enumeration**: Non-admin attempting `list` on `/admins`.
