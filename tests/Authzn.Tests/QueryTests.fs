module RealTree.Authzn.Tests.QueryTests

open System
open System.Threading
open System.Threading.Tasks
open Xunit
open RealTree.Authzn
open RealTree.Authzn.Tests.Helpers

// Both resolvers below admit "t1" for the principal marker on key "tenant", and the orgs in this
// set for the hierarchy marker.
let private subtree = Set.ofList [ "o1"; "o2" ]

// Implements IScopeValueEnumerator as well as IScopeValueResolver, so visibleScopeAsync can
// enumerate its markers.
let private admits (key: string) (marker: MarkerName) (requestValue: string) =
    match marker.Value with
    | ScopeMarkers.Principal when key = "tenant" -> requestValue = "t1"
    | ScopeMarkers.Hierarchy -> Set.contains requestValue subtree
    | _ -> false

let private dualResolver =
    { new IScopeValueResolver with
        member _.AdmitsAsync(_principal, key, marker, requestValue, _cancellationToken) =
            ValueTask<bool>(admits key marker requestValue)
      interface IScopeValueEnumerator with
          member _.EnumerateScopeAsync(_principal, key, marker, _cancellationToken) =
              ValueTask<ScopeValueSet option>(
                  match marker.Value with
                  | ScopeMarkers.Principal when key = "tenant" -> Some(Values(Set.singleton "t1"))
                  | ScopeMarkers.Hierarchy -> Some(Values subtree)
                  | _ -> None
              ) }

// Admits the same values as dualResolver but does not implement IScopeValueEnumerator.
let private matchOnlyResolver = syncResolver (fun _principal key marker requestValue -> admits key marker requestValue)

// Grants reports:read confined by the principal marker on "tenant" and the hierarchy marker on
// "org"; with dualResolver the grant admits tenant "t1" and orgs "o1" and "o2".
let private orgReaderRole =
    { Id = RoleId "org-reader"
      Name = "Org Reader"
      Grants =
        [ { Permission = PermissionPattern.parse "reports:read"
            Scope = Map.ofList [ "tenant", ScopeValue.principal; "org", ScopeValue.hierarchy ]
            Condition = None
            Metadata = GrantMetadata.empty } ] }

let private orgReaderAssignment = Assignment.create testPrincipal (RoleId "org-reader")

let private scopeOf (org: string) = Map.ofList [ "tenant", "t1"; "org", org ]
let private noAttrs (_: 'T) : AttributeBag = Map.empty

[<Fact>]
let ``filterAsync keeps only the candidates the grant admits`` () =
    task {
        let engine = buildEngineWithResolver [ orgReaderRole ] [ orgReaderAssignment ] dualResolver

        let! visible =
            Engine.filterAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") [ "o1"; "o2"; "o3" ] scopeOf noAttrs

        Assert.Equal<string list>([ "o1"; "o2" ], visible)
    }

[<Fact>]
let ``filterAsync returns every candidate for an unconstrained grant`` () =
    task {
        let engine = buildEngineWithResolver [ adminRole ] [ Assignment.create testPrincipal (RoleId "admin") ] dualResolver

        let! visible =
            Engine.filterAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") [ "o1"; "o2"; "o3" ] scopeOf noAttrs

        Assert.Equal<string list>([ "o1"; "o2"; "o3" ], visible)
    }

[<Fact>]
let ``filterAsync returns nothing when no grant matches the permission`` () =
    task {
        let engine = buildEngineWithResolver [ orgReaderRole ] [ orgReaderAssignment ] dualResolver

        let! visible =
            Engine.filterAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "write") [ "o1"; "o2" ] scopeOf noAttrs

        Assert.Empty visible
    }

[<Fact>]
let ``filterAsync applies the grant's ABAC condition per candidate`` () =
    task {
        let role =
            { Id = RoleId "low-only"
              Name = "Low Only"
              Grants =
                [ { Permission = PermissionPattern.parse "reports:read"
                    Scope = Map.empty
                    Condition = Some(fun attrs -> attrs |> Map.tryFind "level" = Some(box "low"))
                    Metadata = GrantMetadata.empty } ] }

        let engine = buildEngine [ role ] [ Assignment.create testPrincipal (RoleId "low-only") ]
        let attrsOf (org: string) : AttributeBag = Map.ofList [ "level", box (if org = "o1" then "low" else "high") ]

        let! visible =
            Engine.filterAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") [ "o1"; "o2" ] scopeOf attrsOf

        Assert.Equal<string list>([ "o1" ], visible)
    }

[<Fact>]
let ``filterAsync excludes a candidate whose ABAC condition throws`` () =
    task {
        // filterAsync, like evaluateAsync, treats a condition that throws as false and drops the
        // candidate.
        let role =
            { Id = RoleId "approver"
              Name = "Approver"
              Grants =
                [ { Permission = PermissionPattern.parse "reports:read"
                    Scope = Map.empty
                    Condition = Some(fun attrs -> unbox<int> (Map.find "amount" attrs) < 10)
                    Metadata = GrantMetadata.empty } ] }

        let engine = buildEngine [ role ] [ Assignment.create testPrincipal (RoleId "approver") ]
        // o1 carries "amount"; o2 omits it, so the condition throws on the missing key.
        let attrsOf (org: string) : AttributeBag =
            if org = "o1" then Map.ofList [ "amount", box 5 ] else Map.empty

        let! visible =
            Engine.filterAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") [ "o1"; "o2" ] scopeOf attrsOf

        Assert.Equal<string list>([ "o1" ], visible)
    }

[<Fact>]
let ``filterAsync keeps a candidate exactly when evaluateAsync allows it`` () =
    task {
        // In "t1" the "strict" grant's condition fails but the "open" grant allows. In "t3" only the
        // failing "strict" grant matches, and in "t2" no grant matches.
        let grant tenant condition =
            { Permission = PermissionPattern.parse "reports:read"
              Scope = Map.ofList [ "tenant", ScopeValue.Literal tenant ]
              Condition = condition
              Metadata = GrantMetadata.empty }

        let strict =
            { Id = RoleId "strict"
              Name = "Strict"
              Grants = [ grant "t1" (Some(fun _ -> false)); grant "t3" (Some(fun _ -> false)) ] }

        let openRole = { Id = RoleId "open"; Name = "Open"; Grants = [ grant "t1" None ] }

        let engine =
            buildEngine
                [ strict; openRole ]
                [ Assignment.create testPrincipal (RoleId "strict")
                  Assignment.create testPrincipal (RoleId "open") ]

        let permission = PermissionId.create "reports" "read"
        let tenantOf (tenant: string) : ScopeBag = Map.ofList [ "tenant", tenant ]
        let tenants = [ "t1"; "t2"; "t3" ]

        let! visible = Engine.filterAsync engine CancellationToken.None testPrincipal permission tenants tenantOf noAttrs

        let! decisions =
            tenants
            |> List.map (fun tenant ->
                AuthorizationRequest.create testPrincipal permission
                |> AuthorizationRequest.withScope (tenantOf tenant)
                |> Engine.evaluateAsync engine CancellationToken.None)
            |> Task.WhenAll

        Assert.Equal<string list>([ "t1" ], visible)
        Assert.Equal(Allowed(RoleId "open", PermissionPattern.parse "reports:read"), decisions[0])
        Assert.Equal(Denied DenyReason.ScopeMismatch, decisions[1])
        Assert.Equal(Denied DenyReason.AttributeEvaluationFailed, decisions[2])
    }

[<Fact>]
let ``mayAnyAsync is true within the tenant, false in another tenant or for another permission`` () =
    task {
        let engine = buildEngineWithResolver [ orgReaderRole ] [ orgReaderAssignment ] dualResolver
        let read = PermissionId.create "reports" "read"

        let! inTenant = Engine.mayAnyAsync engine CancellationToken.None testPrincipal read (Map.ofList [ "tenant", "t1" ])
        let! otherTenant = Engine.mayAnyAsync engine CancellationToken.None testPrincipal read (Map.ofList [ "tenant", "t2" ])
        let! otherPermission = Engine.mayAnyAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "write") (Map.ofList [ "tenant", "t1" ])

        Assert.True inTenant // mayAnyAsync treats the omitted "org" key as satisfiable
        Assert.False otherTenant
        Assert.False otherPermission
    }

[<Fact>]
let ``visibleScopeAsync materialises the grant's markers into a clause`` () =
    task {
        let engine = buildEngineWithResolver [ orgReaderRole ] [ orgReaderAssignment ] dualResolver

        let! constr = Engine.visibleScopeAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") (Map.ofList [ "tenant", "t1" ])

        match constr with
        | Restricted [ clause ] ->
            Assert.Equal(Values(Set.ofList [ "t1" ]), clause.["tenant"])
            Assert.Equal(Values(Set.ofList [ "o1"; "o2" ]), clause.["org"])
        | other -> failwith $"expected a single Restricted clause, got {other}"
    }

[<Fact>]
let ``visibleScopeAsync returns Everything for an unconstrained grant`` () =
    task {
        let engine = buildEngineWithResolver [ adminRole ] [ Assignment.create testPrincipal (RoleId "admin") ] dualResolver

        let! constr = Engine.visibleScopeAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") Map.empty

        Assert.Equal(Everything, constr)
    }

[<Fact>]
let ``visibleScopeAsync returns Nothing when no grant admits the partial scope`` () =
    task {
        let engine = buildEngineWithResolver [ orgReaderRole ] [ orgReaderAssignment ] dualResolver

        let! constr = Engine.visibleScopeAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") (Map.ofList [ "tenant", "t2" ])

        Assert.Equal(Nothing, constr)
    }

[<Fact>]
let ``visibleScopeAsync raises when a relevant marker cannot be enumerated`` () =
    task {
        // matchOnlyResolver admits "t1" for the principal marker, so the grant is relevant to the
        // partial scope, but it does not implement IScopeValueEnumerator.
        let engine = buildEngineWithResolver [ orgReaderRole ] [ orgReaderAssignment ] matchOnlyResolver

        let! ex =
            Assert.ThrowsAsync<NotSupportedException>(fun () ->
                Engine.visibleScopeAsync engine CancellationToken.None testPrincipal (PermissionId.create "reports" "read") (Map.ofList [ "tenant", "t1" ])
                :> Task)

        Assert.NotNull ex
    }

[<Fact>]
let ``every query refuses a marker the resolver does not recognise, even against its own text`` () =
    task {
        // The grant scopes "tenant" to the marker "acme", whose text form is "@acme". dualResolver
        // neither admits nor enumerates that marker, and a marker is never compared as text.
        let role =
            { Id = RoleId "acme-reader"
              Name = "Acme Reader"
              Grants =
                [ { Permission = PermissionPattern.parse "reports:read"
                    Scope = Map.ofList [ "tenant", ScopeValue.marker "acme" ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let engine =
            buildEngineWithResolver [ role ] [ Assignment.create testPrincipal (RoleId "acme-reader") ] dualResolver

        let read = PermissionId.create "reports" "read"
        let acme = Map.ofList [ "tenant", "@acme" ]

        let! decision =
            AuthorizationRequest.create testPrincipal read
            |> AuthorizationRequest.withScope acme
            |> Engine.evaluateAsync engine CancellationToken.None

        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)

        let! visible = Engine.filterAsync engine CancellationToken.None testPrincipal read [ acme ] id noAttrs
        Assert.Empty(visible)

        let! reachable = Engine.mayAnyAsync engine CancellationToken.None testPrincipal read acme
        Assert.False(reachable)

        let! constr = Engine.visibleScopeAsync engine CancellationToken.None testPrincipal read acme
        Assert.Equal(Nothing, constr)
    }

[<Fact>]
let ``visibleScopeAsync throws NotSupportedException when a relevant grant carries an ABAC condition`` () =
    task {
        let condRole =
            RoleBuilder.create "cond" "Conditional"
            |> RoleBuilder.grant "reports:read" None (Some(fun _ -> false))
            |> RoleBuilder.build

        let engine = buildEngine [ condRole ] [ Assignment.create testPrincipal (RoleId "cond") ]
        let read = PermissionId.create "reports" "read"

        let! _ =
            Assert.ThrowsAsync<NotSupportedException>(fun () ->
                Engine.visibleScopeAsync engine CancellationToken.None testPrincipal read Map.empty :> Task)

        ()
    }

[<Fact>]
let ``visibleScopeAsync narrows unscoped and marker grants to partialScope`` () =
    task {
        let engine = buildEngine [ adminRole ] [ Assignment.create testPrincipal (RoleId "admin") ]
        let read = PermissionId.create "reports" "read"

        let! constr =
            Engine.visibleScopeAsync engine CancellationToken.None testPrincipal read (Map.ofList [ "tenant", "acme" ])

        Assert.Equal(Restricted [ Map.ofList [ "tenant", Values(Set.singleton "acme") ] ], constr)
    }

[<Fact>]
let ``visibleScopeAsync prunes clauses with empty enumerated sets to Nothing`` () =
    task {
        let emptyHierarchyResolver =
            { new IScopeValueResolver with
                member _.AdmitsAsync(_principal, key, marker, requestValue, _ct) =
                    ValueTask<bool>(marker.Value = ScopeMarkers.Principal && key = "tenant" && requestValue = "t1")
              interface IScopeValueEnumerator with
                  member _.EnumerateScopeAsync(_principal, key, marker, _ct) =
                      ValueTask<ScopeValueSet option>(
                          match marker.Value with
                          | ScopeMarkers.Principal when key = "tenant" -> Some(Values(Set.singleton "t1"))
                          | ScopeMarkers.Hierarchy -> Some(Values Set.empty)
                          | _ -> None
                      ) }

        let engine = buildEngineWithResolver [ orgReaderRole ] [ orgReaderAssignment ] emptyHierarchyResolver
        let read = PermissionId.create "reports" "read"

        let! constr =
            Engine.visibleScopeAsync engine CancellationToken.None testPrincipal read (Map.ofList [ "tenant", "t1" ])

        Assert.Equal(Nothing, constr)
    }

[<Fact>]
let ``mayAnyAsync returns false without a resolver when grant scope holds a marker`` () =
    task {
        let engine = buildEngine [ orgReaderRole ] [ orgReaderAssignment ]
        let read = PermissionId.create "reports" "read"

        let! anyEmpty = Engine.mayAnyAsync engine CancellationToken.None testPrincipal read Map.empty
        Assert.False(anyEmpty)
    }

[<Fact>]
let ``filterAsync does not invoke attributesOf when matching grant has no condition`` () =
    task {
        let engine = buildEngine [ adminRole ] [ Assignment.create testPrincipal (RoleId "admin") ]
        let read = PermissionId.create "reports" "read"
        let mutable attrCalls = 0

        let! visible =
            Engine.filterAsync
                engine
                CancellationToken.None
                testPrincipal
                read
                [ "o1"; "o2" ]
                scopeOf
                (fun _ ->
                    attrCalls <- attrCalls + 1
                    Map.empty)

        Assert.Equal<string list>([ "o1"; "o2" ], visible)
        Assert.Equal(0, attrCalls)
    }

[<Fact>]
let ``visibleScopeAsync keeps an AnyValue key, so the resource must have a value for it`` () =
    task {
        let anyOrg =
            { new IScopeValueResolver with
                member _.AdmitsAsync(_, _, _, _, _) = ValueTask<bool> true
              interface IScopeValueEnumerator with
                  member _.EnumerateScopeAsync(_, _, _, _) = ValueTask<_>(Some AnyValue) }

        let role =
            RoleBuilder.create "r" "R"
            |> RoleBuilder.grant "reports:read" (Some(Map.ofList [ "org", ScopeValue.hierarchy ])) None
            |> RoleBuilder.build

        let engine = buildEngineWithResolver [ role ] [ Assignment.create testPrincipal role.Id ] anyOrg
        let read = PermissionId.create "reports" "read"
        let visible = Engine.visibleScopeAsync engine CancellationToken.None testPrincipal read

        let! openConstraint = visible Map.empty
        Assert.Equal(Restricted [ Map.ofList [ "org", AnyValue ] ], openConstraint)

        let! narrowed = visible (Map.ofList [ "org", "o1" ])
        Assert.Equal(Restricted [ Map.ofList [ "org", Values(Set.singleton "o1") ] ], narrowed)

        // The rule the constraint has to match: evaluateAsync denies a resource with no org.
        let! withoutOrg =
            AuthorizationRequest.create testPrincipal read |> Engine.evaluateAsync engine CancellationToken.None

        Assert.Equal(Denied DenyReason.ScopeMismatch, withoutOrg)
    }

[<Fact>]
let ``a resource whose scope value holds a hidden character does not match, and does not fail the list`` () =
    task {
        let role =
            RoleBuilder.create "r" "R"
            |> RoleBuilder.grant "reports:read" (Some(Map.ofList [ "tenant", ScopeValue.Literal "acme" ])) None
            |> RoleBuilder.build

        let engine = buildEngine [ role ] [ Assignment.create testPrincipal role.Id ]

        let! kept =
            Engine.filterAsync
                engine
                CancellationToken.None
                testPrincipal
                (PermissionId.create "reports" "read")
                [ "acme"; "ac\u200Bme"; "\u202Eacme" ]
                (fun tenant -> Map.ofList [ "tenant", tenant ])
                noAttrs

        Assert.Equal<string list>([ "acme" ], kept)
    }
