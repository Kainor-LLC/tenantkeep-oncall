import Foundation

// The permissions every sign-in asks for, in one place.
//
// AuthKitMSAL signs in with this list, and CredentialKit's
// `LapsCredentialScopes.signInBaseline` is this list. Before, each kept its own copy, and the
// two drifted before 1.0: CredentialKit's also named `BitLockerKey.ReadBasic.All`, which the
// sign-in never asked for, so nothing ever asked for it and the key list could not load in an
// organization that had consented through sign-in. AuthKit is the one module both already
// import, so neither gains an import by reading it from here.

/// What the sign-in, the restore at launch, the session check, the move to the read
/// registration and the check before switching into a customer ask Microsoft for, and
/// nothing more.
///
/// **Adding to this list signs people out.** The restore asks for these silently and drops
/// the session when that fails, so a permission an organization has not granted, put here,
/// ends every session in that organization at the next launch, and a person who is not an
/// administrator could not sign back in. That is why `BitLockerKey.ReadBasic.All` is not
/// here: a Windows device's screen asks for it on its own, when the person chooses to.
public enum SignInScopes {
    public static let all: [String] = [
        "DeviceManagementManagedDevices.Read.All",
        "Device.Read.All",
        "DeviceLocalCredential.ReadBasic.All"
    ]
}
