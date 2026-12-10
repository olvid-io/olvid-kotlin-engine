# Version 1.3.6
2026-12-10

- Notify the contact when aborting a SAS-based trust establishment protocol.
- Add a new sync atom in preparation for threads in Olvid.
- Add 2 new capabilities in preparation for livekit video calls.
- Check the "typ" header of Keycloak signed JWT (present since the Olvid Keycloak plugin 4.8.1).
- Support for resuming an Olvid web session through a dedicated protocol.

# Version 1.3.5
2026-11-24

- Fix an issue with ephemeral settings handling in Keycloak-managed groups.

# Version 1.3.4
2026-11-07

- Fix a `GroupV2Protocol` bug introduced by 1.3.3. 

# Version 1.3.3
2026-11-07

- Added some additional input checks to avoid throwing unexpectedly.
- Upgrade to the latest version of Jackson as the next Android release will set `minSdk = 26`. 

# Version 1.3.2
2026-11-02

- Add a `BlocklistedCertificatesTrustManager` to block compromised eMudhra certificates.
- Add support for synchronizing custom profile pictures across devices.

# Version 1.3.1
2026-10-21

- Make `processAndroidPushNotification()` block until the engine has finished initializing.

# Version 1.3.0
2026-10-17

- Add an anti-replay mechanism for pre-key encrypted messages (DB schema change).
- Added some safeguards in Encoded decoding functions.

# Version 1.2.5
2026-10-17

- Fix a gap in the groupV2 seed rotation after someone leaves a group. 

# Version 1.2.4
2026-10-15

- Add support for GIF proxy in the server well-known.
- Fix an issue the keycloak contact addition protocol.

# Version 1.2.3
2026-10-02

- Fix an issue with Keycloak blobs containing duplicate identities.

# Version 1.2.2
2026-10-01

- Added new type of ObvSyncAtom `TYPE_UNREAD_DISCUSSIONS_CHANGE`.
- Fix a memory leak in the `SecureFile` implementation.

# Version 1.2.1
2026-09-21

- Added a new type of ObvSyncAtom `TYPE_PREFERRED_REACTION_CHANGE`.

# Version 1.2.0
2026-09-01

- First public release of the Olvid Kotlin Engine to GitHub and Maven.
- This engine was initially part of the [Olvid for Android repository](https://github.com/olvid-io/olvid-android) and was written in pure Java.
