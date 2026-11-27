# Overlay compatibility (Discord / Medal)

Discord and Medal inject signed DLLs from user-writable folders and inline-hook
the rendering path. MCGuard does **not** trust a folder or a file name. It
discovers the installed build from the uninstall registry, pins that version's
signed binaries in an on-machine database, and compares the loaded module's
signer, install root, version, and SHA-256 against it.

Nothing has to be passed on the command line. `build.ps1` generates the database
from the installed applications, and the guardian evaluates every loaded module
on its normal 2 s sweep.

## 1. Registry discovery

`OverlayDiscovery` reads these uninstall roots in HKCU and HKLM, for both
registry views:

```
SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall
```

For each rule in `overlays.json`, it matches `DisplayName` against
`registryName` and reads:

| Value | Use |
|---|---|
| `DisplayName` | `Discord` / `Medal` identity |
| `DisplayVersion` | installed version, e.g. `1.0.9270` / `2648.669.1` |
| `InstallLocation` | root that must contain the loaded module |

If the registry has several Discord builds (stable + Canary), the install whose
root contains the loaded module is selected first. If `InstallLocation` is
missing, `%LOCALAPPDATA%\<DisplayName>` is used when it exists.

## 2. On-machine version/hash database

`tools/Build-OverlayDb.ps1` performs the local enrollment:

1. Find each rule's registry install and version.
2. Recursively collect DLLs under `InstallLocation` whose names match the
   rule's `modulePatterns`.
3. Skip files under an `app-<other version>` or `recorder-<other version>`
   directory. This prevents old builds from being enrolled as the current one.
4. Require `Get-AuthenticodeSignature` to be `Valid` and the signer to contain
   the rule's signer.
5. Record `id` + `version` + `signerContains` + `{ file name: SHA-256 }`.

The result is `overlays.db.json` next to the guardian:

```json
{
  "overlays": [
    {
      "id": "discord-overlay",
      "version": "1.0.9270",
      "signerContains": "Discord Inc.",
      "files": {
        "DiscordHook64.dll": "fc4697...",
        "discord_overlay_sdk_x64.dll": "19b28e..."
      }
    }
  ]
}
```

`build.ps1` runs the builder automatically and copies the database into the
output folder. Use `-SkipOverlayDb` only for a build on a machine where the
target machine's overlay database will be supplied separately:

```powershell
./build.ps1                 # discovers overlays, writes overlays.db.json
./build.ps1 -SkipOverlayDb  # reuse an existing database
```

If `MCGUARD_MANIFEST_KEY` is set, the builder HMAC-signs the database with the
same key. At runtime the guardian requires a signature when that key is set; it
rejects an unsigned database rather than treating a local edit as policy.
If `manifest.json` is used, regenerate it after the database changes
(`tools/New-Manifest.ps1`).

## 3. Runtime decision

`OverlayAllowlist.Evaluate` denies unless **all** of these hold:

| Condition | Discord example | Medal example |
|---|---|---|
| File/process name matches a rule | `DiscordHook*.dll` / `Discord*.exe` | `medal-hook*-v2.dll` / `Medal*.exe` |
| File is under the discovered `InstallLocation` | `%LOCALAPPDATA%\Discord\...` | `%LOCALAPPDATA%\Medal\...` |
| Authenticode is trusted | WinVerifyTrust = Trusted | WinVerifyTrust = Trusted |
| Signer contains the rule/database signer | `Discord Inc.` | `B.V.` (`Medal B.V.` / older `Ferox Games B.V.`) |
| Path version equals `DisplayVersion` when present | `...\app-1.0.9270\...` | `...\recorder-<version>\...` |
| Version has a database entry | `1.0.9270` | `2648.669.1` |
| File SHA-256 equals the database value | pinned | pinned |

A module in a `\Discord\` or `\Medal\` path that fails any condition is a
`[overlay]` violation, not an allowlist bypass. Unknown versions, a missing
database, an unsigned/wrong-signer file, and a hash mismatch all fail closed.

The database also pins the signed overlay **injector/helper executables**
(`Discord*.exe`, `Medal*.exe`). The guardian evaluates those process images with
the same signer/version/hash rules and, when the kernel driver is active, calls
`IOCTL_ALLOW_PID` so the driver does not strip Discord/Medal's handle opens.
Only verified PIDs are enrolled; the driver never decides trust by itself.

The signer lookup is cached by path + file modification time, and the database
is cached by path + mtime, so the 2 s module sweep is not re-running
WinVerifyTrust or rereading the database on every module.

## 4. `.text` hooks: attribution, not exemption

Overlays inline-hook `glfw.dll` / `vulkan-1.dll`. Killing the game for that
would break compatibility; skipping `.text` integrity would be a bypass.

`TextIntegrityCheck`:

1. Builds the verified `.text` address ranges of modules that passed
   `OverlayAllowlist` (not their whole module range, so writable overlay data
   cannot be used as a trampoline).
2. On a `.text` mismatch in `OverlayHookableTextModules`
   (`glfw.dll`, `vulkan-1.dll`, `opengl32.dll`), groups changed bytes and
   decodes a branch at each group (E9/EB/E8, FF 25, 48 B8 … FF E0, B8 … FF E0,
   68 … C3).
3. Allows the mismatch **only if every group's target lands inside an allowed
   overlay module**.
4. Verifies the overlay binaries' own `.text` as well, so a cheat cannot patch
   an allowed overlay into a trampoline host.
5. Keeps `jvm.dll` and `lwjgl.dll` strictly disk-hashed; overlays have no
   business patching them.

If attribution fails (unknown patch, private trampoline, chained detour), the
result is a violation. Set `allowOverlayTextHooks: false` for strict mode, or
remove a module from `overlayHookableTextModules` to narrow it.

## 5. Bypass analysis

| Attack | Result |
|---|---|
| Drop unsigned `DiscordHook64.dll` in the Discord install root | signer check fails → violation |
| Rename another vendor's signed DLL to `DiscordHook64.dll` | signer mismatch → violation |
| Copy the legitimate signed `DiscordHook64.dll` to `%TEMP%\Discord\...` | outside the registry-discovered install root → violation |
| Copy an old signed `DiscordHook64.dll` into the current `app-<version>` tree | path/DB version and hash disagree → violation |
| Modify bytes in a signed overlay | Authenticode invalid, and the DB hash no longer matches → violation |
| Patch `glfw.dll` to jump into an allowed overlay | attribution allows the jump, but executing requires the overlay's own code; the cheat's code still needs a module/manual-map and is caught there |
| Patch the allowed overlay itself to host shellcode | overlay `.text` is disk-verified → violation |
| Patch `jvm.dll`/`lwjgl.dll` and jump into an overlay | those modules are not hookable → violation |
| Replace the overlay file while it is loaded | next sweep rechecks signer/version/hash → violation |

**Residual risk:** a signed overlay is a trusted code-hosting surface; a
sufficiently advanced cheat could try to use overlay gadgets. That requires the
overlay to be loaded, does not provide arbitrary execution, and the cheat's own
mapped code remains detectable.

**Database trust:** without `MCGUARD_MANIFEST_KEY`, `overlays.db.json` is local
policy and is accepted unsigned. Set the key (and rebuild/re-sign) when the
database must be tamper-evident. The prototype HMAC scheme should be replaced
with a public-key signature before shipping outside a lab.

## Configuration

`overlays.json`:

```json
{ "overlays": [
  { "id": "discord-overlay", "registryName": "Discord",
    "signerContains": "Discord Inc.",
    "pathContains": [ "\\Discord\\" ],
    "modulePatterns": [ "DiscordHook*.dll", "discord_overlay_sdk_*.dll" ],
    "processPatterns": [ "Discord*.exe" ] },
  { "id": "medal-overlay", "registryName": "Medal",
    "signerContains": "B.V.",
    "pathContains": [ "\\Medal\\" ],
    "modulePatterns": [ "medal-hook*-v2.dll", "medal-openxr*.dll", "medal-steam-hooks*.dll" ],
    "processPatterns": [ "Medal*.exe" ] }
] }
```

`guard.config.json`:

- `overlayHookableTextModules`: default `["glfw.dll","vulkan-1.dll","opengl32.dll"]`
- `allowOverlayTextHooks`: default `true`

## Verification

Normal launch (no flags needed): start Discord/Medal, then
`dist2\MCGuard.Launcher.exe`. The guardian log shows discovery and database
state:

```
overlay discovery: discord-overlay 1.0.9270 at C:\Users\...\Discord
overlay discovery: medal-overlay 2648.669.1 at C:\Users\...\Medal
overlay database: C:\...\dist2\overlays.db.json
```

When the overlays load, the module sweep reports:

```
info  [overlay] Verified overlay discord-overlay 1.0.9270
info  [overlay] Verified overlay medal-overlay 2648.669.1
```

Optional read-only decision check for a specific file:

```powershell
dist2\MCGuard.Guardian.exe --diagnose --pid <live-pid> `
  --config dist2\guard.config.json `
  --overlay "<DiscordHook64.dll path>" `
  --overlay "<medal-hook64-v2.dll path>"
```

Output columns are `overlay  <Verdict>  <rule-id>  <version>  <message>  <path>`.
Use `--overlay-process "<path-to-Discord.exe>"` to check the injector exe that
the driver allowlist uses. The normal launch path does not require either
command.
