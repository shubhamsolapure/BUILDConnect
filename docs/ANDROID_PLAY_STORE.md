# BUILDConnect Android / Google Play preparation

This project uses a Trusted Web Activity (TWA) to publish the existing BUILDConnect PWA on Google Play. The Android shell opens the existing Render website; it does not replace the Flask backend or Neon PostgreSQL database.

## Fixed Android identity

- App name: BUILDConnect
- Package/application ID: `com.buildconnect.app` (permanent; do not change after first Play release)
- Website: `https://buildconnect-4pi1.onrender.com/`
- Web app manifest: `https://buildconnect-4pi1.onrender.com/manifest.webmanifest`
- Android launch mode: Trusted Web Activity
- Backend/database: existing Render + Neon deployment

## Before building

1. Deploy the latest `main` branch to Render.
2. Open the live manifest URL and confirm it returns valid JSON with the BUILDConnect name, `start_url`, `scope`, and icon URLs.
3. Confirm the live service worker URL `https://buildconnect-4pi1.onrender.com/sw.js` loads successfully.
4. Generate Android PNG icons from the existing artwork without changing the branding. From the repository root, run `py -m pip install cairosvg` and `py scripts/generate_android_icons.py`. This creates `buildconnect-icon-192.png` and `buildconnect-icon-512.png`. Commit both PNG files, then update the two `icons[].src` entries in `manifest.webmanifest` to those PNG paths (and set their MIME types to `image/png`) before deploying. Do not point the manifest at files that have not been committed and deployed. Use the 512×512 PNG for the Play Store high-resolution icon as well.
5. Test the website on a phone: registration/login, each role's main screens, worker directory, project applications, work offers, notifications, and logout. All authenticated data must remain online and must not be cached by the service worker.

## Build the Android wrapper on Windows

Install Node.js LTS. On first Bubblewrap setup, allow it to install/configure the required Android build dependencies, or install a compatible JDK and Android SDK.

In PowerShell:

```powershell
npm install -g @bubblewrap/cli
mkdir BUILDConnect-Android
cd BUILDConnect-Android
bubblewrap init --manifest=https://buildconnect-4pi1.onrender.com/manifest.webmanifest
```

When Bubblewrap asks, confirm:
- Package ID / Application ID: `com.buildconnect.app`
- App name: `BUILDConnect`
- Host: `buildconnect-4pi1.onrender.com`
- Start URL and scope: keep the values from the manifest unless testing identifies a problem.

Bubblewrap creates `twa-manifest.json` and the Android project. Review those values before building. Then run:

```powershell
bubblewrap build
```

Use the generated signed AAB for Play Console. Build output names can vary by Bubblewrap version; check its final output rather than assuming a filename.

## Signing key — critical

Keep the upload/signing keystore and its passwords in a secure private backup. Never commit the keystore, passwords, private keys, or signing credentials to GitHub or expose them in screenshots. Losing the signing key can prevent future updates. If Play App Signing is enabled, follow Play Console's signing instructions and use the **app signing certificate** fingerprint for website-to-app verification.

## Digital Asset Links

After the Android package is built and the final signing certificate is known, obtain the SHA-256 certificate fingerprint. For a Play-distributed app, use the app signing certificate shown in Play Console (not automatically the local upload-key fingerprint).

Create this file in the repository:

`/.well-known/assetlinks.json`

Its contents must follow this shape, replacing the fingerprint with the exact colon-separated SHA-256 value:

```json
[
  {
    "relation": ["delegate_permission/common.handle_all_urls"],
    "target": {
      "namespace": "android_app",
      "package_name": "com.buildconnect.app",
      "sha256_cert_fingerprints": [
        "REPLACE_WITH_REAL_SHA256_FINGERPRINT"
      ]
    }
  }
]
```

Do not deploy the placeholder. Commit the real file, let Render deploy it, then verify that this exact public URL returns the JSON with HTTP 200:

`https://buildconnect-4pi1.onrender.com/.well-known/assetlinks.json`

The Flask route is prepared to serve this file once it exists. TWA verification will fail until the package ID and certificate fingerprint match exactly.

## Play Console checklist

- Create the Play Console developer account through an eligible adult account holder. Google requires account holders to be at least 18 and charges a one-time US$25 registration fee.
- Create the app with package ID `com.buildconnect.app`.
- Complete the store listing, app access instructions for reviewers, privacy policy, Data safety form, content rating, target audience and country availability.
- Upload the Android App Bundle (AAB) to internal testing first.
- Test on physical Android devices and resolve login, navigation, display, and backend errors.
- Complete any testing track requirements shown in that Play Console account before requesting production access. New personal developer accounts created after 13 November 2023 currently have a closed-test requirement of at least 12 opted-in testers for 14 continuous days before applying for production access.
- Submit for review only after the app and its privacy disclosures are accurate.

## Important operating model

The Android TWA is a client for the existing website. Keep business logic, authentication, APIs, and database access on the existing backend. Never put database credentials or server secrets in the Android project. Normal website updates can be deployed through the existing Render workflow without rebuilding the Android package, provided the app's package identity, launch domain, and TWA association remain unchanged.

## Official references

- Google: [Publish a PWA on Google Play with Bubblewrap](https://developers.google.com/chromeos/app-development/publish/pwa-in-play)
- Chrome: [Trusted Web Activity integration](https://developer.chrome.com/docs/android/trusted-web-activity/integration-guide)
- Chrome: [Digital Asset Links for Android web apps](https://developer.chrome.com/docs/android/trusted-web-activity/android-for-web-devs)
- Google Play: [Developer account setup](https://support.google.com/googleplay/android-developer/answer/6112435)
- Google Play: [Testing requirements for new personal developer accounts](https://support.google.com/googleplay/android-developer/answer/14151465)
