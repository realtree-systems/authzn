module RealTree.Authzn.Tests.TypeTests

open System
open Xunit
open RealTree.Authzn

[<Fact>]
let ``PermissionId.parse parses resource:action format`` () =
    let p = PermissionId.parse "documents:read"
    Assert.Equal("documents", p.Resource.Value)
    Assert.Equal("read", p.Action.Value)

[<Fact>]
let ``PermissionId.parse handles hierarchical resources`` () =
    let p = PermissionId.parse "project:task:read"
    Assert.Equal("project:task", p.Resource.Value)
    Assert.Equal("read", p.Action.Value)

[<Theory>]
[<InlineData("")>]
[<InlineData("nocolon")>]
[<InlineData(":read")>]
[<InlineData("documents:")>]
[<InlineData("*")>]
[<InlineData("*:*")>]
[<InlineData("invoices:*")>]
[<InlineData("*:read")>]
[<InlineData("documents :read")>]
[<InlineData("project::read")>]
[<InlineData("docs*:read")>]
let ``PermissionId.parse rejects text that is not a concrete permission`` (text: string) =
    Assert.Throws<ArgumentException>(fun () -> PermissionId.parse text |> ignore) |> ignore
    Assert.True((PermissionId.tryParse text).IsNone)

[<Fact>]
let ``PermissionId.parse rejects null`` () =
    Assert.Throws<ArgumentException>(fun () -> PermissionId.parse null |> ignore) |> ignore

[<Fact>]
let ``PermissionId.create rejects an action holding a colon, which would not round-trip`` () =
    Assert.Throws<ArgumentException>(fun () -> PermissionId.create "a" "b:c" |> ignore) |> ignore

[<Fact>]
let ``PermissionId.tryParse returns Some for valid`` () =
    let result = PermissionId.tryParse "docs:read"
    Assert.True(result.IsSome)
    Assert.Equal("docs", result.Value.Resource.Value)

[<Theory>]
[<InlineData("documents:write")>]
[<InlineData("project:task:read")>]
let ``PermissionId text round-trips`` (text: string) =
    let p = PermissionId.parse text
    Assert.Equal(text, PermissionId.format p)
    Assert.Equal(p, PermissionId.parse (PermissionId.format p))

[<Fact>]
let ``PermissionPattern.parse reads star alone and star:star as everything`` () =
    Assert.Equal(PermissionPattern.everything, PermissionPattern.parse "*")
    Assert.Equal(PermissionPattern.everything, PermissionPattern.parse "*:*")
    Assert.Equal("*", PermissionPattern.format PermissionPattern.everything)

[<Fact>]
let ``PermissionPattern.parse reads a wildcard in either segment`` () =
    Assert.Equal(
        { Resource = Segment.Exactly(ResourceName.create "documents"); Action = Segment.Any },
        PermissionPattern.parse "documents:*"
    )

    Assert.Equal(
        { Resource = Segment.Any; Action = Segment.Exactly(ActionName.create "read") },
        PermissionPattern.parse "*:read"
    )

[<Theory>]
[<InlineData("project:*:read")>]
[<InlineData("docs*:read")>]
[<InlineData("documents:re*d")>]
[<InlineData("documents :read")>]
[<InlineData("nocolon")>]
[<InlineData("")>]
let ``PermissionPattern.parse rejects text that is not a pattern`` (text: string) =
    Assert.Throws<ArgumentException>(fun () -> PermissionPattern.parse text |> ignore) |> ignore
    Assert.True((PermissionPattern.tryParse text).IsNone)

[<Theory>]
[<InlineData("*")>]
[<InlineData("documents:*")>]
[<InlineData("*:read")>]
[<InlineData("documents:read")>]
[<InlineData("project:task:*")>]
let ``PermissionPattern text round-trips`` (text: string) =
    let p = PermissionPattern.parse text
    Assert.Equal(text, PermissionPattern.format p)
    Assert.Equal(p, PermissionPattern.parse (PermissionPattern.format p))

[<Fact>]
let ``isWildcard is true when the resource or the action is any`` () =
    Assert.True(PermissionPattern.isWildcard (PermissionPattern.parse "*"))
    Assert.True(PermissionPattern.isWildcard (PermissionPattern.parse "documents:*"))
    Assert.True(PermissionPattern.isWildcard (PermissionPattern.parse "*:read"))
    Assert.False(PermissionPattern.isWildcard (PermissionPattern.parse "documents:read"))

[<Fact>]
let ``covers matches each segment exactly or as any`` () =
    let covers pattern permission =
        PermissionPattern.covers (PermissionId.parse permission) (PermissionPattern.parse pattern)

    Assert.True(covers "*" "documents:read")
    Assert.True(covers "documents:*" "documents:read")
    Assert.True(covers "*:read" "documents:read")
    Assert.True(covers "project:task:*" "project:task:read")
    Assert.False(covers "documents:*" "invoices:read")
    Assert.False(covers "*:read" "documents:write")
    Assert.False(covers "project:*" "project:task:read")

[<Fact>]
let ``exactly covers one permission and nothing else`` () =
    let read = PermissionId.parse "documents:read"
    Assert.Equal(PermissionPattern.parse "documents:read", PermissionPattern.exactly read)
    Assert.True(PermissionPattern.covers read (PermissionPattern.exactly read))
    Assert.False(PermissionPattern.covers (PermissionId.parse "documents:write") (PermissionPattern.exactly read))

[<Theory>]
[<InlineData("acme")>]
[<InlineData("")>]
[<InlineData("@acme")>]
[<InlineData("@@acme")>]
[<InlineData("a@b")>]
let ``a literal reads back as the same literal, whatever its text`` (text: string) =
    let value = ScopeValue.Literal text
    Assert.Equal(value, ScopeValue.parse (ScopeValue.format value))

[<Fact>]
let ``a literal starting with the prefix is written with the prefix doubled`` () =
    Assert.Equal("@@acme", ScopeValue.format (ScopeValue.Literal "@acme"))
    Assert.Equal(ScopeValue.Literal "@acme", ScopeValue.parse "@@acme")

[<Fact>]
let ``the text form reads markers and literals`` () =
    Assert.Equal(ScopeValue.principal, ScopeValue.parse "@principal")
    Assert.Equal(ScopeValue.marker "custom", ScopeValue.parse "@custom")
    Assert.Equal(ScopeValue.Literal "acme", ScopeValue.parse "acme")
    Assert.Equal("@principal", ScopeValue.format ScopeValue.principal)

[<Theory>]
[<InlineData("")>]
[<InlineData("@principal")>]
[<InlineData("my marker")>]
let ``a marker name is non-empty, has no whitespace and does not start with the prefix`` (name: string) =
    Assert.Throws<ArgumentException>(fun () -> MarkerName.create name |> ignore) |> ignore

[<Fact>]
let ``parseScope and formatScope are inverses`` () =
    let scope: GrantScope =
        Map.ofList [ "tenant", ScopeValue.Literal "@acme"; "owner", ScopeValue.principal; "org", ScopeValue.Literal "o1" ]

    Assert.Equal<GrantScope>(scope, ScopeValue.parseScope (ScopeValue.formatScope scope))

[<Fact>]
let ``PrincipalId value extracts string`` () =
    let pid = PrincipalId "alice"
    Assert.Equal("alice", PrincipalId.value pid)

[<Fact>]
let ``RoleId value extracts string`` () =
    let rid = RoleId "admin"
    Assert.Equal("admin", RoleId.value rid)

[<Fact>]
let ``PrincipalId equality`` () =
    Assert.Equal(PrincipalId "a", PrincipalId "a")
    Assert.NotEqual(PrincipalId "a", PrincipalId "b")

[<Fact>]
let ``RoleId equality`` () =
    Assert.Equal(RoleId "x", RoleId "x")
    Assert.NotEqual(RoleId "x", RoleId "y")

[<Fact>]
let ``Assignment.isActiveAt returns true for simple active assignment`` () =
    let a = Assignment.create (PrincipalId "u") (RoleId "r")
    Assert.True(Assignment.isActiveAt DateTimeOffset.UtcNow a)

[<Fact>]
let ``Assignment.isActiveAt returns false for revoked assignment`` () =
    let a = Assignment.create (PrincipalId "u") (RoleId "r") |> Assignment.revoke
    Assert.False(Assignment.isActiveAt DateTimeOffset.UtcNow a)

[<Fact>]
let ``Assignment.isActiveAt respects NotBefore`` () =
    let future = DateTimeOffset.UtcNow.AddHours(1.0)

    let a =
        { Assignment.create (PrincipalId "u") (RoleId "r") with
            NotBefore = Some future }

    Assert.False(Assignment.isActiveAt DateTimeOffset.UtcNow a)
    Assert.True(Assignment.isActiveAt (future.AddMinutes(1.0)) a)

[<Fact>]
let ``Assignment.isActiveAt respects NotAfter`` () =
    let past = DateTimeOffset.UtcNow.AddHours(-1.0)

    let a =
        { Assignment.create (PrincipalId "u") (RoleId "r") with
            NotAfter = Some past }

    Assert.False(Assignment.isActiveAt DateTimeOffset.UtcNow a)
    Assert.True(Assignment.isActiveAt (past.AddMinutes(-1.0)) a)

[<Fact>]
let ``an allowed decision carries the role and permission that matched`` () =
    let d = Allowed(RoleId "r", PermissionPattern.parse "a:b")
    Assert.True(d.IsAllowed)

    match d with
    | Allowed(role, permission) ->
        Assert.Equal(RoleId "r", role)
        Assert.Equal(PermissionPattern.parse "a:b", permission)
    | Denied reason -> failwith $"expected Allowed, got Denied {reason}"

[<Fact>]
let ``a denied decision carries the reason and nothing else`` () =
    let d = Denied DenyReason.NoAssignments
    Assert.False(d.IsAllowed)

    match d with
    | Denied reason -> Assert.Equal(DenyReason.NoAssignments, reason)
    | Allowed(role, permission) -> failwith $"expected Denied, got Allowed {role} {permission}"

[<Fact>]
let ``identifiers expose their text as Value and ToString`` () =
    Assert.Equal("alice", (PrincipalId "alice").Value)
    Assert.Equal("alice", (PrincipalId "alice").ToString())
    Assert.Equal("editor", (RoleId "editor").Value)
    Assert.Equal("editor", (RoleId "editor").ToString())
    Assert.Equal("abc", (GrantKey "abc").Value)
    Assert.Equal("abc", (GrantKey "abc").ToString())

[<Theory>]
[<InlineData("documents:read")>]
[<InlineData("project:task:write")>]
let ``PermissionId.ToString is the text parse reads`` (text: string) =
    Assert.Equal(text, (PermissionId.parse text).ToString())

[<Theory>]
[<InlineData("*")>]
[<InlineData("documents:*")>]
[<InlineData("*:read")>]
[<InlineData("documents:read")>]
let ``PermissionPattern.ToString is the text parse reads`` (text: string) =
    Assert.Equal(text, (PermissionPattern.parse text).ToString())

[<Theory>]
[<InlineData("acme")>]
[<InlineData("@principal")>]
[<InlineData("@@literal")>]
let ``ScopeValue.ToString is the text parse reads`` (text: string) =
    Assert.Equal(text, (ScopeValue.parse text).ToString())

[<Fact>]
let ``tryParse and tryCreate return None for invalid text`` () =
    Assert.Equal(None, ScopeValue.tryParse "@")
    Assert.Equal(Some(ScopeValue.Literal "acme"), ScopeValue.tryParse "acme")
    Assert.Equal(None, MarkerName.tryCreate "@principal")
    Assert.True((MarkerName.tryCreate "principal").IsSome)

[<Theory>]
[<InlineData("")>]
[<InlineData("   ")>]
[<InlineData(" alice")>]
[<InlineData("alice ")>]
[<InlineData("\talice")>]
let ``identifier factories reject empty, whitespace and padded ids`` (bad: string) =
    Assert.Throws<ArgumentException>(fun () -> PrincipalId.create bad |> ignore) |> ignore
    Assert.Throws<ArgumentException>(fun () -> RoleId.create bad |> ignore) |> ignore
    Assert.Throws<ArgumentException>(fun () -> GrantKey.create bad |> ignore) |> ignore

[<Fact>]
let ``identifier factories reject null`` () =
    Assert.Throws<ArgumentException>(fun () -> PrincipalId.create null |> ignore) |> ignore
    Assert.Throws<ArgumentException>(fun () -> RoleId.create null |> ignore) |> ignore
    Assert.Throws<ArgumentException>(fun () -> GrantKey.create null |> ignore) |> ignore

[<Fact>]
let ``PermissionPattern.overlaps detects wildcard and exact intersections`` () =
    let overlaps a b =
        PermissionPattern.overlaps (PermissionPattern.parse a) (PermissionPattern.parse b)

    Assert.True(overlaps "system:*" "*")
    Assert.True(overlaps "system:*" "*:restart")
    Assert.True(overlaps "system:restart" "system:*")
    Assert.True(overlaps "system:restart" "*:restart")
    Assert.False(overlaps "system:*" "documents:*")
    Assert.False(overlaps "system:read" "system:write")

[<Fact>]
let ``PermissionPattern.matchesResourcePrefix catches wildcards and hierarchical children`` () =
    let matches prefix pattern =
        PermissionPattern.matchesResourcePrefix prefix (PermissionPattern.parse pattern)

    Assert.True(matches "system" "system:restart")
    Assert.True(matches "system" "system:secrets:read")
    Assert.True(matches "system" "*")
    Assert.True(matches "system" "*:restart")
    Assert.False(matches "system" "system-logs:read")
    Assert.False(matches "system" "documents:read")
    Assert.Throws<ArgumentException>(fun () -> matches "system:*" "system:read" |> ignore) |> ignore
    Assert.Throws<ArgumentException>(fun () -> matches "" "system:read" |> ignore) |> ignore

/// One name per kind of hidden character: a control character (NUL, tab, delete, next line), a
/// zero-width or other invisible one, a text-direction one, and one outside the BMP.
let private hiddenCharacters =
    [ 0x0000; 0x0009; 0x000A; 0x007F; 0x0085; 0x00AD; 0x034F; 0x061C; 0x115F; 0x17B4; 0x180B; 0x180E
      0x200B; 0x200C; 0x200D; 0x200E; 0x200F; 0x2028; 0x2029; 0x202A; 0x202E; 0x2060; 0x2066; 0x2069
      0x2800; 0x3164; 0xFE0F; 0xFEFF; 0xFFA0; 0xE0001; 0xE0041; 0xE0100 ]
    |> List.map Char.ConvertFromUtf32

let private grantScoped key value (_: string) =
    RoleBuilder.create "r" "R"
    |> RoleBuilder.grant "docs:read" (Some(Map.ofList [ key, ScopeValue.Literal value ])) None
    |> RoleBuilder.build
    |> ignore

[<Fact>]
let ``names, ids and grant scopes reject invisible, text-direction and control characters`` () =
    for hidden in hiddenCharacters do
        for text in [ hidden + "ab"; "a" + hidden + "b"; "ab" + hidden ] do
            let rejects (create: string -> unit) =
                let error = Assert.Throws<ArgumentException>(fun () -> create text)
                Assert.Contains($"U+{Char.ConvertToUtf32(hidden, 0):X4}", error.Message)
                Assert.DoesNotContain(hidden, error.Message, StringComparison.Ordinal)

            rejects (PrincipalId.create >> ignore)
            rejects (RoleId.create >> ignore)
            rejects (ResourceName.create >> ignore)
            rejects (ActionName.create >> ignore)
            rejects (MarkerName.create >> ignore)
            rejects (fun t -> PermissionId.parse (t + ":read") |> ignore)
            rejects (fun t -> PermissionPattern.parse (t + ":*") |> ignore)
            rejects (fun t -> grantScoped "tenant" t t)
            // The union cases skip create, so the stores check the ids as well.
            rejects (fun t -> Assignment.create (PrincipalId t) (RoleId "r") |> ignore)
            rejects (fun t -> InMemoryRoleStore().Add { Id = RoleId t; Name = "R"; Grants = [] })
            Assert.Equal(None, PermissionId.tryParse (text + ":read"))
            Assert.Throws<ArgumentException>(fun () -> grantScoped text "acme" text) |> ignore

[<Fact>]
let ``names, ids and grant scopes accept visible text in any language`` () =
    for text in [ "\u00E7a"; "Jos\u00E9"; "c\u0327a"; "\u6771\u4EAC"; "\u0645\u062D\u0645\u062F"; "\u05D3\u05D5\u05D3"; "\u0928\u092E\u0938\u094D\u0924\u0947"; "\U0001F600" ] do
        Assert.Equal(text, (PrincipalId.create text).Value)
        Assert.Equal(text, (RoleId.create text).Value)
        Assert.Equal(text, (MarkerName.create text).Value)
        Assert.Equal(text + ":" + text, string (PermissionId.create text text))
        grantScoped text text text
