module RealTree.Authzn.Tests.GrantStoreTests

open System
open System.Threading
open RealTree.Authzn
open RealTree.Authzn.Tests.Helpers
open Xunit

let private makeRole () : Role =
    { Id = RoleId "r"
      Name = "Reader"
      Grants =
        [ { Permission = PermissionPattern.parse "documents:read"
            Scope = Map.ofList [ "tenant", ScopeValue.Literal "acme" ]
            Condition = None
            Metadata = GrantMetadata.empty } ] }

let private grantKey (role: Role) = GrantKey.forGrant role.Grants[0]

/// A well-formed key that names none of the grants in these tests.
let private unknownKey = GrantKey.create (String('0', 64))

[<Fact>]
let ``forGrant leaves metadata out of the key`` () =
    let g1 =
        { Permission = PermissionPattern.parse "documents:read"
          Scope = Map.ofList [ "tenant", ScopeValue.Literal "acme"; "app", ScopeValue.Literal "billing" ]
          Condition = None
          Metadata = GrantMetadata.empty }
    let g2 =
        { g1 with
            Metadata =
                { GrantMetadata.empty with
                    Source = Some "x"
                    RevokedAt = Some DateTimeOffset.UtcNow } }
    Assert.Equal(GrantKey.forGrant g1, GrantKey.forGrant g2)

[<Fact>]
let ``forGrant differs when permission differs`` () =
    let g1 =
        { Permission = PermissionPattern.parse "documents:read"
          Scope = Map.empty
          Condition = None
          Metadata = GrantMetadata.empty }
    let g2 = { g1 with Permission = PermissionPattern.parse "documents:write" }
    Assert.NotEqual<GrantKey>(GrantKey.forGrant g1, GrantKey.forGrant g2)

[<Fact>]
let ``forGrant differs when scope differs`` () =
    let g1 =
        { Permission = PermissionPattern.parse "documents:read"
          Scope = Map.ofList [ "tenant", ScopeValue.Literal "acme" ]
          Condition = None
          Metadata = GrantMetadata.empty }
    let g2 = { g1 with Scope = Map.ofList [ "tenant", ScopeValue.Literal "other" ] }
    Assert.NotEqual<GrantKey>(GrantKey.forGrant g1, GrantKey.forGrant g2)

let private keyOf (permission: string) (scope: (string * ScopeValue) list) =
    GrantKey.forGrant
        { Permission = PermissionPattern.parse permission
          Scope = Map.ofList scope
          Condition = None
          Metadata = GrantMetadata.empty }

[<Fact>]
let ``forGrant tells apart a value holding separators from two keys`` () =
    // Joined as "k=v" pairs separated by ';', both scopes would read "a=1;b=2". The grants admit
    // different requests, and with a shared key RevokeGrantAsync on one would revoke both.
    Assert.NotEqual<GrantKey>(
        keyOf "docs:read" [ "a", ScopeValue.Literal "1;b=2" ],
        keyOf "docs:read" [ "a", ScopeValue.Literal "1"; "b", ScopeValue.Literal "2" ]
    )

[<Fact>]
let ``forGrant tells apart an action holding separators from an action and a scope`` () =
    // An action may hold ';'. Without the length prefix forGrant writes before each piece of text,
    // both grants would encode as "...;=;docs;=;a;k;L;v", because the action's ';' characters would
    // read as the scope's separators.
    Assert.NotEqual<GrantKey>(keyOf "docs:a" [ "k", ScopeValue.Literal "v" ], keyOf "docs:a;k;L;v" [])

[<Fact>]
let ``forGrant tells apart a literal from a marker of the same text`` () =
    Assert.NotEqual<GrantKey>(
        keyOf "docs:read" [ "owner", ScopeValue.Literal "principal" ],
        keyOf "docs:read" [ "owner", ScopeValue.principal ]
    )

[<Fact>]
let ``forGrant tells apart a wildcard from a name`` () =
    Assert.NotEqual<GrantKey>(keyOf "docs:*" [], keyOf "docs:read" [])

[<Fact>]
let ``forGrant encoding is pinned`` () =
    // Consumers store grant keys for later RevokeGrantAsync calls, so an encoding change must also
    // replace the version tag "authzn-grant-key/2". Any change to this grant's encoding fails here.
    Assert.Equal(
        GrantKey.create "32333d2afcc9b58b6b55e0fd5025b5781dbd4bd78fd84b20302d79be6838eaba",
        keyOf "documents:read" [ "tenant", ScopeValue.Literal "acme" ]
    )

[<Fact>]
let ``revoke stamps RevokedAt + RevokedBy on the matching grant`` () =
    task {
        let role = makeRole ()
        let roleStore = InMemoryRoleStore()
        roleStore.Add(role)
        let grantStore = InMemoryGrantStore(roleStore) :> IGrantStore
        let key = grantKey role
        let at = DateTimeOffset.UtcNow
        let! _ = grantStore.RevokeGrantAsync(role.Id, key, testPrincipal, at, CancellationToken.None)
        let! refreshed = (roleStore :> IRoleStore).GetRoleAsync(role.Id, CancellationToken.None)
        let updated = refreshed.Value.Grants[0]
        Assert.Equal(Some at, updated.Metadata.RevokedAt)
        Assert.Equal(Some testPrincipal, updated.Metadata.RevokedBy)
    }

[<Fact>]
let ``revoking an already-revoked grant keeps the first RevokedAt and RevokedBy`` () =
    task {
        let role = makeRole ()
        let roleStore = InMemoryRoleStore()
        roleStore.Add(role)
        let grantStore = InMemoryGrantStore(roleStore) :> IGrantStore
        let key = grantKey role
        let first = DateTimeOffset.UtcNow
        let! _ = grantStore.RevokeGrantAsync(role.Id, key, testPrincipal, first, CancellationToken.None)
        let! _ = grantStore.RevokeGrantAsync(role.Id, key, PrincipalId "someone-else", first.AddHours 1.0, CancellationToken.None)
        let! refreshed = (roleStore :> IRoleStore).GetRoleAsync(role.Id, CancellationToken.None)
        let updated = refreshed.Value.Grants[0]
        Assert.Equal(Some first, updated.Metadata.RevokedAt)
        Assert.Equal(Some testPrincipal, updated.Metadata.RevokedBy)
    }

[<Fact>]
let ``reinstate clears RevokedAt + RevokedBy`` () =
    task {
        let role = makeRole ()
        let roleStore = InMemoryRoleStore()
        roleStore.Add(role)
        let grantStore = InMemoryGrantStore(roleStore) :> IGrantStore
        let key = grantKey role
        let! _ = grantStore.RevokeGrantAsync(role.Id, key, testPrincipal, DateTimeOffset.UtcNow, CancellationToken.None)
        let! _ = grantStore.ReinstateGrantAsync(role.Id, key, CancellationToken.None)
        let! refreshed = (roleStore :> IRoleStore).GetRoleAsync(role.Id, CancellationToken.None)
        let updated = refreshed.Value.Grants[0]
        Assert.Equal(None, updated.Metadata.RevokedAt)
        Assert.Equal(None, updated.Metadata.RevokedBy)
    }

[<Fact>]
let ``revoke on unknown role is a no-op`` () =
    task {
        let roleStore = InMemoryRoleStore()
        let grantStore = InMemoryGrantStore(roleStore) :> IGrantStore
        let key = unknownKey
        let! revoked = grantStore.RevokeGrantAsync(RoleId "missing", key, testPrincipal, DateTimeOffset.UtcNow, CancellationToken.None)
        let! reinstated = grantStore.ReinstateGrantAsync(RoleId "missing", key, CancellationToken.None)
        Assert.False revoked
        Assert.False reinstated
        let! r = (roleStore :> IRoleStore).GetRoleAsync(RoleId "missing", CancellationToken.None)
        Assert.Equal(None, r)
    }

[<Fact>]
let ``revoke on unknown grant inside a known role is a no-op`` () =
    task {
        let role = makeRole ()
        let roleStore = InMemoryRoleStore()
        roleStore.Add(role)
        let grantStore = InMemoryGrantStore(roleStore) :> IGrantStore
        let! revoked = grantStore.RevokeGrantAsync(role.Id, unknownKey, testPrincipal, DateTimeOffset.UtcNow, CancellationToken.None)
        let! reinstated = grantStore.ReinstateGrantAsync(role.Id, unknownKey, CancellationToken.None)
        Assert.False revoked
        Assert.False reinstated
        let! refreshed = (roleStore :> IRoleStore).GetRoleAsync(role.Id, CancellationToken.None)
        Assert.Equal(None, refreshed.Value.Grants[0].Metadata.RevokedAt)
    }

[<Fact>]
let ``revoke then evaluate denies with GrantNotActive`` () =
    task {
        let role = makeRole ()
        let roleStore = InMemoryRoleStore()
        roleStore.Add(role)
        let grantStore = InMemoryGrantStore(roleStore) :> IGrantStore
        let assignmentStore = InMemoryAssignmentStore()
        assignmentStore.Add(Assignment.create testPrincipal role.Id)
        let! _ = grantStore.RevokeGrantAsync(role.Id, grantKey role, testPrincipal, DateTimeOffset.UtcNow, CancellationToken.None)
        let engine = AuthorizationEngine.create roleStore assignmentStore
        let req =
            AuthorizationRequest.create testPrincipal (PermissionId.create "documents" "read")
            |> AuthorizationRequest.withScope (Map.ofList [ "tenant", "acme" ])
        let! d = Engine.evaluateAsync engine CancellationToken.None req
        Assert.False(d.IsAllowed)
        Assert.Equal(Denied DenyReason.GrantNotActive, d)
    }

[<Fact>]
let ``AuthorizationHost.RevokeGrant records the engine's time and ReinstateGrant clears it`` () =
    task {
        let now = DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero)

        let role =
            RoleBuilder.create "ops" "Ops"
            |> RoleBuilder.grantEverywhere "docs:read"
            |> RoleBuilder.grantEverywhere "docs:write"
            |> RoleBuilder.build

        let roleStore = InMemoryRoleStore()
        roleStore.Add role

        let host =
            AuthorizationConfig.defaultConfig
            |> AuthorizationConfig.useRoleStore roleStore
            |> AuthorizationConfig.assign "user-1" "ops"
            |> AuthorizationConfig.useTimeProvider (FixedTimeProvider now)
            |> AuthorizationHost.build

        let decide permission =
            AuthorizationRequest.create testPrincipal (PermissionId.parse permission)
            |> Engine.evaluateAsync host.Engine CancellationToken.None

        let readKey = GrantKey.forGrant role.Grants.Head
        host.RevokeGrant(role.Id, readKey, PrincipalId "admin") |> ignore

        let! stored = (roleStore :> IRoleStore).GetRoleAsync(role.Id, CancellationToken.None)
        let read, write = stored.Value.Grants[0], stored.Value.Grants[1]
        Assert.Equal(Some now, read.Metadata.RevokedAt)
        Assert.Equal(Some(PrincipalId "admin"), read.Metadata.RevokedBy)
        Assert.Equal(None, write.Metadata.RevokedAt)

        let! readRevoked = decide "docs:read"
        let! writeKept = decide "docs:write"
        Assert.Equal(Denied DenyReason.GrantNotActive, readRevoked)
        Assert.True(writeKept.IsAllowed)

        host.ReinstateGrant(role.Id, readKey) |> ignore

        let! readReinstated = decide "docs:read"
        Assert.True(readReinstated.IsAllowed)
    }

[<Fact>]
let ``AuthorizationHost.RevokeGrant and ReinstateGrant throw with a custom role store`` () =
    let customRoleStore =
        { new IRoleStore with
            member _.GetRoleAsync(_, _) = System.Threading.Tasks.Task.FromResult(None) }

    let host =
        AuthorizationConfig.defaultConfig
        |> AuthorizationConfig.useRoleStore customRoleStore
        |> AuthorizationHost.build

    let key = unknownKey

    Assert.Throws<InvalidOperationException>(fun () -> host.RevokeGrant(RoleId "r", key, PrincipalId "admin") |> ignore)
    |> ignore

    Assert.Throws<InvalidOperationException>(fun () -> host.ReinstateGrant(RoleId "r", key) |> ignore)
    |> ignore

[<Fact>]
let ``AddRole preserves per-grant revocations on matching GrantKeys until ReinstateGrant`` () =
    task {
        let initial =
            RoleBuilder.create "ops" "Ops"
            |> RoleBuilder.grantEverywhere "docs:read"
            |> RoleBuilder.grantEverywhere "docs:write"
            |> RoleBuilder.build

        let host =
            AuthorizationConfig.defaultConfig
            |> AuthorizationConfig.addRole initial
            |> AuthorizationConfig.assign "user-1" "ops"
            |> AuthorizationHost.build

        let readKey = GrantKey.forGrant initial.Grants.Head
        host.RevokeGrant(RoleId "ops", readKey, PrincipalId "security") |> ignore

        // Updating the role to add metrics:read must not silently resurrect the revoked docs:read grant.
        let updated =
            RoleBuilder.create "ops" "Ops"
            |> RoleBuilder.grantEverywhere "docs:read"
            |> RoleBuilder.grantEverywhere "docs:write"
            |> RoleBuilder.grantEverywhere "metrics:read"
            |> RoleBuilder.build

        host.AddRole(updated)

        let! readAfterUpdate =
            AuthorizationRequest.create testPrincipal (PermissionId.parse "docs:read")
            |> Engine.evaluateAsync host.Engine CancellationToken.None

        let! metricsAfterUpdate =
            AuthorizationRequest.create testPrincipal (PermissionId.parse "metrics:read")
            |> Engine.evaluateAsync host.Engine CancellationToken.None

        Assert.Equal(Denied DenyReason.GrantNotActive, readAfterUpdate)
        Assert.True(metricsAfterUpdate.IsAllowed)

        host.ReinstateGrant(RoleId "ops", readKey) |> ignore

        let! readAfterReinstate =
            AuthorizationRequest.create testPrincipal (PermissionId.parse "docs:read")
            |> Engine.evaluateAsync host.Engine CancellationToken.None

        Assert.True(readAfterReinstate.IsAllowed)
    }

/// A host whose role "ops" holds docs:read and docs:edit, and the two roles used to replace it.
let private hostWithTwoGrants () =
    let withEdit () =
        RoleBuilder.create "ops" "Ops"
        |> RoleBuilder.grantEverywhere "docs:read"
        |> RoleBuilder.grantEverywhere "docs:edit"
        |> RoleBuilder.build

    let withoutEdit =
        RoleBuilder.create "ops" "Ops"
        |> RoleBuilder.grantEverywhere "docs:read"
        |> RoleBuilder.build

    let host =
        AuthorizationConfig.defaultConfig
        |> AuthorizationConfig.addRole (withEdit ())
        |> AuthorizationConfig.assign "user-1" "ops"
        |> AuthorizationHost.build

    host, withEdit (), withoutEdit, GrantKey.forGrant (withEdit ()).Grants[1]

let private mayEdit (host: AuthorizationHost) =
    AuthorizationRequest.create testPrincipal (PermissionId.parse "docs:edit")
    |> Engine.evaluateAsync host.Engine CancellationToken.None

[<Fact>]
let ``a revocation survives a version of the role without the grant`` () =
    task {
        let host, withEdit, withoutEdit, editKey = hostWithTwoGrants ()
        host.RevokeGrant(RoleId "ops", editKey, PrincipalId "security") |> ignore

        host.AddRole withoutEdit
        host.AddRole withoutEdit
        host.AddRole withEdit
        let! readded = mayEdit host
        Assert.Equal(Denied DenyReason.GrantNotActive, readded)

        host.ReinstateGrant(RoleId "ops", editKey) |> ignore
        host.AddRole withoutEdit
        host.AddRole withEdit
        let! reinstated = mayEdit host
        Assert.True reinstated.IsAllowed
    }

[<Fact>]
let ``a grant can be reinstated while the role does not hold it`` () =
    task {
        let host, withEdit, withoutEdit, editKey = hostWithTwoGrants ()
        host.RevokeGrant(RoleId "ops", editKey, PrincipalId "security") |> ignore
        host.AddRole withoutEdit
        host.ReinstateGrant(RoleId "ops", editKey) |> ignore
        host.AddRole withEdit

        let! decision = mayEdit host
        Assert.True decision.IsAllowed
    }

[<Fact>]
let ``a revocation does not carry over to another role with an equal grant`` () =
    task {
        let host, withEdit, _, editKey = hostWithTwoGrants ()
        host.RevokeGrant(RoleId "ops", editKey, PrincipalId "security") |> ignore
        host.AddRole { withEdit with Id = RoleId "other" }
        host.AddAssignment(Assignment.create testPrincipal (RoleId "other"))

        let! decision = mayEdit host
        Assert.True decision.IsAllowed
    }

[<Fact>]
let ``revoking a grant that has only RevokedBy keeps the first revoker`` () =
    task {
        let role = makeRole ()
        let first = Some(PrincipalId "first")
        let grant = { role.Grants.Head with Metadata = { GrantMetadata.empty with RevokedBy = first } }
        let store = InMemoryRoleStore()
        store.Add { role with Grants = [ grant ] }

        let! _ =
            (InMemoryGrantStore store :> IGrantStore)
                .RevokeGrantAsync(role.Id, grantKey role, PrincipalId "second", DateTimeOffset.UnixEpoch, CancellationToken.None)

        let! stored = (store :> IRoleStore).GetRoleAsync(role.Id, CancellationToken.None)
        Assert.Equal(first, stored.Value.Grants.Head.Metadata.RevokedBy)
    }

[<Fact>]
let ``a role with a grant that has null metadata is rejected`` () =
    let role = makeRole ()
    let grant = { role.Grants.Head with Metadata = Unchecked.defaultof<GrantMetadata> }

    Assert.Throws<ArgumentException>(fun () -> InMemoryRoleStore().Add { role with Grants = [ grant ] })
    |> ignore

[<Fact>]
let ``revoking and reinstating a grant report whether anything matched`` () =
    let host, _, withoutEdit, editKey = hostWithTwoGrants ()
    let ops, admin = RoleId "ops", PrincipalId "admin"

    Assert.True(host.RevokeGrant(ops, editKey, admin))
    Assert.True(host.RevokeGrant(ops, editKey, admin), "already revoked")
    Assert.False(host.RevokeGrant(RoleId "Ops", editKey, admin), "role id in another case")
    Assert.False(host.RevokeGrant(ops, unknownKey, admin), "no such grant")

    host.AddRole withoutEdit
    Assert.False(host.RevokeGrant(ops, editKey, admin), "the role no longer holds the grant")
    Assert.True(host.ReinstateGrant(ops, editKey), "a recorded revocation is cleared")
    Assert.False(host.ReinstateGrant(ops, editKey), "nothing left to clear")

[<Fact>]
let ``a grant key in upper case names the same grant`` () =
    task {
        let host, _, _, editKey = hostWithTwoGrants ()
        let upper = GrantKey.create (editKey.Value.ToUpperInvariant())
        Assert.Equal(editKey, upper)
        Assert.True(host.RevokeGrant(RoleId "ops", upper, PrincipalId "admin"))

        let! decision = mayEdit host
        Assert.Equal(Denied DenyReason.GrantNotActive, decision)
    }

[<Fact>]
let ``text that cannot be a grant key is rejected`` () =
    let host, _, _, editKey = hostWithTwoGrants ()
    let text = editKey.Value

    for invalid in [ null; ""; "deadbeef"; " " + text; text + "0"; text.Substring 1 + "g"; text.Substring 1 + "\u0661" ] do
        Assert.Throws<ArgumentException>(fun () -> GrantKey.create invalid |> ignore) |> ignore

    // The union case skips create, so the host checks the key as well.
    for invalid in [ GrantKey(text.ToUpperInvariant()); GrantKey "deadbeef"; GrantKey null ] do
        Assert.Throws<ArgumentException>(fun () -> host.RevokeGrant(RoleId "ops", invalid, PrincipalId "admin") |> ignore)
        |> ignore

[<Fact>]
let ``forGrant rejects text with an unpaired surrogate`` () =
    // UTF-8 would replace both values with U+FFFD, giving two different scopes one key.
    for value in [ String('\uD800', 1); String('\uDC00', 1) ] do
        Assert.Throws<ArgumentException>(fun () -> keyOf "docs:read" [ "tenant", ScopeValue.Literal value ] |> ignore)
        |> ignore

    keyOf "docs:read" [ "tenant", ScopeValue.Literal "\U0001F600" ] |> ignore
