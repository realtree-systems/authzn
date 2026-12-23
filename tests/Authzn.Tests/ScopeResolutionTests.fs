module RealTree.Authzn.Tests.ScopeResolutionTests

open System.Threading
open System.Threading.Tasks
open Xunit
open RealTree.Authzn
open RealTree.Authzn.Tests.Helpers

[<Fact>]
let ``hierarchy marker allows when resolver confirms membership`` () =
    task {
        let role =
            { Id = RoleId "org-reader"
              Name = "Org Reader"
              Grants =
                [ { Permission = PermissionPattern.parse "reports:read"
                    Scope = Map.ofList [ "org", ScopeValue.hierarchy ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let resolver =
            syncResolver (fun _principal _key grantValue requestValue ->
                if grantValue.Value = ScopeMarkers.Hierarchy then
                    // The hierarchy is org "acme" and its child "acme/engineering".
                    requestValue = "acme" || requestValue = "acme/engineering"
                else
                    false)

        let engine =
            buildEngineWithResolver
                [ role ]
                [ Assignment.create testPrincipal (RoleId "org-reader") ]
                resolver

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "reports" "read")
            |> AuthorizationRequest.withScope (Map.ofList [ "org", "acme/engineering" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.True(decision.IsAllowed)
    }

[<Fact>]
let ``hierarchy marker denies when resolver rejects membership`` () =
    task {
        let role =
            { Id = RoleId "org-reader"
              Name = "Org Reader"
              Grants =
                [ { Permission = PermissionPattern.parse "reports:read"
                    Scope = Map.ofList [ "org", ScopeValue.hierarchy ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let resolver =
            syncResolver (fun _principal _key grantValue _requestValue ->
                if grantValue.Value = ScopeMarkers.Hierarchy then
                    false
                else
                    false)

        let engine =
            buildEngineWithResolver
                [ role ]
                [ Assignment.create testPrincipal (RoleId "org-reader") ]
                resolver

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "reports" "read")
            |> AuthorizationRequest.withScope (Map.ofList [ "org", "other-corp" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.False(decision.IsAllowed)
        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)
    }

// A request scope value equal to a marker's text form ("@custom", "@principal") does not satisfy a
// grant scoped to that marker. Otherwise a resource whose stored scope value is that text would
// match the grant without the resolver admitting it.
[<Fact>]
let ``a marker the resolver does not admit does not match its own text`` () =
    task {
        let role =
            { Id = RoleId "scoped"
              Name = "Scoped"
              Grants =
                [ { Permission = PermissionPattern.parse "docs:read"
                    Scope = Map.ofList [ "tenant", ScopeValue.marker "custom" ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let resolver =
            syncResolver (fun _principal _key _marker _requestValue -> false)

        let engine =
            buildEngineWithResolver
                [ role ]
                [ Assignment.create testPrincipal (RoleId "scoped") ]
                resolver

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "docs" "read")
            |> AuthorizationRequest.withScope (Map.ofList [ "tenant", "@custom" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)
    }

[<Fact>]
let ``without a resolver a marker matches nothing, not even its own text`` () =
    task {
        let role =
            { Id = RoleId "scoped"
              Name = "Scoped"
              Grants =
                [ { Permission = PermissionPattern.parse "docs:read"
                    Scope = Map.ofList [ "tenant", ScopeValue.principal ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let engine =
            buildEngine
                [ role ]
                [ Assignment.create testPrincipal (RoleId "scoped") ]

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "docs" "read")
            |> AuthorizationRequest.withScope (Map.ofList [ "tenant", "@principal" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)
    }

[<Fact>]
let ``all scope keys must match for grant to apply`` () =
    task {
        let role =
            { Id = RoleId "multi-scoped"
              Name = "Multi Scoped"
              Grants =
                [ { Permission = PermissionPattern.parse "docs:write"
                    Scope = Map.ofList [ "tenant", ScopeValue.Literal "acme"; "project", ScopeValue.Literal "alpha" ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let engine =
            buildEngine [ role ] [ Assignment.create testPrincipal (RoleId "multi-scoped") ]

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "docs" "write")
            |> AuthorizationRequest.withScope (Map.ofList [ "tenant", "acme"; "project", "alpha" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.True(decision.IsAllowed)
    }

[<Fact>]
let ``scope mismatch when one of multiple keys does not match`` () =
    task {
        let role =
            { Id = RoleId "multi-scoped"
              Name = "Multi Scoped"
              Grants =
                [ { Permission = PermissionPattern.parse "docs:write"
                    Scope = Map.ofList [ "tenant", ScopeValue.Literal "acme"; "project", ScopeValue.Literal "alpha" ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let engine =
            buildEngine [ role ] [ Assignment.create testPrincipal (RoleId "multi-scoped") ]

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "docs" "write")
            |> AuthorizationRequest.withScope (Map.ofList [ "tenant", "acme"; "project", "beta" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.False(decision.IsAllowed)
        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)
    }

[<Fact>]
let ``scope mismatch when request is missing a required scope key`` () =
    task {
        let role =
            { Id = RoleId "multi-scoped"
              Name = "Multi Scoped"
              Grants =
                [ { Permission = PermissionPattern.parse "docs:write"
                    Scope = Map.ofList [ "tenant", ScopeValue.Literal "acme"; "project", ScopeValue.Literal "alpha" ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let engine =
            buildEngine [ role ] [ Assignment.create testPrincipal (RoleId "multi-scoped") ]

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "docs" "write")
            |> AuthorizationRequest.withScope (Map.ofList [ "tenant", "acme" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.False(decision.IsAllowed)
        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)
    }

[<Fact>]
let ``unscoped grant allows any request scope`` () =
    task {
        let engine =
            buildEngine [ readerRole ] [ Assignment.create testPrincipal (RoleId "reader") ]

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "documents" "read")
            |> AuthorizationRequest.withScope (Map.ofList [ "tenant", "acme" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.True(decision.IsAllowed)
    }

[<Fact>]
let ``principal marker denies when request value does not match principal id`` () =
    task {
        let role =
            { Id = RoleId "self-service"
              Name = "Self Service"
              Grants =
                [ { Permission = PermissionPattern.parse "profile:edit"
                    Scope = Map.ofList [ "owner", ScopeValue.principal ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let resolver =
            syncResolver (fun principal _key grantValue requestValue ->
                if grantValue.Value = ScopeMarkers.Principal then
                    PrincipalId.value principal = requestValue
                else
                    false)

        let engine =
            buildEngineWithResolver
                [ role ]
                [ Assignment.create testPrincipal (RoleId "self-service") ]
                resolver

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "profile" "edit")
            |> AuthorizationRequest.withScope (Map.ofList [ "owner", "user-999" ])

        let! decision = Engine.evaluateAsync engine CancellationToken.None request
        Assert.False(decision.IsAllowed)
        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)
    }

[<Fact>]
let ``mixed scope with marker and literal both must match`` () =
    task {
        let role =
            { Id = RoleId "team-editor"
              Name = "Team Editor"
              Grants =
                [ { Permission = PermissionPattern.parse "tasks:edit"
                    Scope = Map.ofList [ "owner", ScopeValue.principal; "project", ScopeValue.Literal "alpha" ]
                    Condition = None
                    Metadata = GrantMetadata.empty } ] }

        let resolver =
            syncResolver (fun principal _key grantValue requestValue ->
                if grantValue.Value = ScopeMarkers.Principal then
                    PrincipalId.value principal = requestValue
                else
                    false)

        let engine =
            buildEngineWithResolver
                [ role ]
                [ Assignment.create testPrincipal (RoleId "team-editor") ]
                resolver

        let request =
            AuthorizationRequest.create testPrincipal (PermissionId.create "tasks" "edit")
            |> AuthorizationRequest.withScope (Map.ofList [ "owner", "user-1"; "project", "alpha" ])

        let! allowed = Engine.evaluateAsync engine CancellationToken.None request
        Assert.True(allowed.IsAllowed)

        let request2 =
            AuthorizationRequest.create testPrincipal (PermissionId.create "tasks" "edit")
            |> AuthorizationRequest.withScope (Map.ofList [ "owner", "user-1"; "project", "beta" ])

        let! denied = Engine.evaluateAsync engine CancellationToken.None request2
        Assert.False(denied.IsAllowed)
        Assert.Equal(Denied DenyReason.ScopeMismatch, denied)
    }

// A resolver that is down for the hierarchy marker and admits every value of the principal marker.
let private failing (error: exn) =
    syncResolver (fun _ _ marker _ -> if marker.Value = ScopeMarkers.Hierarchy then raise error else true)

let private read = PermissionId.create "docs" "read"
let private write = PermissionId.create "docs" "write"
let private acme = Map.ofList [ "tenant", "acme" ]

let private grantOf (permission: string) (value: ScopeValue) =
    { Permission = PermissionPattern.parse permission
      Scope = Map.ofList [ "tenant", value ]
      Condition = None
      Metadata = GrantMetadata.empty }

let private engineWith (error: exn) (grants: PermissionGrant list) =
    buildEngineWithResolver
        [ { Id = RoleId "r"; Name = "R"; Grants = grants } ]
        [ Assignment.create testPrincipal (RoleId "r") ]
        (failing error)

let private evaluateRead engine cancellationToken =
    AuthorizationRequest.create testPrincipal read
    |> AuthorizationRequest.withScope acme
    |> Engine.evaluateAsync engine cancellationToken

let private down = System.TimeoutException "directory down" :> exn

[<Fact>]
let ``a resolver that throws for one grant does not block another grant, in either order`` () =
    task {
        let none = CancellationToken.None
        let broken = grantOf "docs:read" ScopeValue.hierarchy
        // A wildcard, so that both grants can be in one role under different keys.
        let working = grantOf "docs:*" (ScopeValue.Literal "acme")

        for grants in [ [ broken; working ]; [ working; broken ] ] do
            let engine = engineWith down grants

            let! decision = evaluateRead engine none
            Assert.True decision.IsAllowed

            let! held = Engine.allowedAmongAsync engine none testPrincipal [ read; write ] acme Map.empty
            Assert.Equal<Set<PermissionId>>(Set.ofList [ read; write ], held)

            let! kept = Engine.filterAsync engine none testPrincipal read [ 1; 2 ] (fun _ -> acme) (fun _ -> Map.empty)
            Assert.Equal<int list>([ 1; 2 ], kept)

            let! any = Engine.mayAnyAsync engine none testPrincipal read acme
            Assert.True any
    }

[<Fact>]
let ``a resolver exception is rethrown when no other grant allows`` () =
    task {
        let none = CancellationToken.None

        let engine =
            engineWith down [ grantOf "docs:read" ScopeValue.hierarchy; grantOf "docs:write" (ScopeValue.Literal "acme") ]

        let throws (call: unit -> Task) =
            task {
                let! error = Assert.ThrowsAsync<System.TimeoutException> call
                Assert.Same(down, error)
            }

        do! throws (fun () -> evaluateRead engine none)
        do! throws (fun () -> Engine.allowedAmongAsync engine none testPrincipal [ read; write ] acme Map.empty)
        do! throws (fun () -> Engine.filterAsync engine none testPrincipal read [ 1 ] (fun _ -> acme) (fun _ -> Map.empty))
        do! throws (fun () -> Engine.mayAnyAsync engine none testPrincipal read acme)

        // The failing grant does not cover docs:write, so the failure cannot change this answer.
        let! held = Engine.allowedAmongAsync engine none testPrincipal [ write ] acme Map.empty
        Assert.Equal<Set<PermissionId>>(Set.singleton write, held)
    }

[<Fact>]
let ``grantsAmongAsync throws a resolver exception although another grant admits the candidate`` () =
    task {
        let engine =
            engineWith down [ grantOf "docs:*" (ScopeValue.Literal "acme"); grantOf "docs:read" ScopeValue.hierarchy ]

        let! _ =
            Assert.ThrowsAsync<System.TimeoutException>(fun () ->
                Engine.grantsAmongAsync engine CancellationToken.None testPrincipal [ read ] acme Map.empty)

        ()
    }

[<Fact>]
let ``a resolver exception for a revoked grant denies instead of throwing`` () =
    task {
        let grant = grantOf "docs:read" ScopeValue.hierarchy
        let revoked = { grant with Metadata = { GrantMetadata.empty with RevokedBy = Some otherPrincipal } }
        let! decision = evaluateRead (engineWith down [ revoked ]) CancellationToken.None
        Assert.Equal(Denied DenyReason.ScopeMismatch, decision)
    }

[<Fact>]
let ``cancellation inside the resolver is thrown at once, and a resolver timeout is not cancellation`` () =
    task {
        let grants = [ grantOf "docs:read" ScopeValue.hierarchy; grantOf "docs:*" (ScopeValue.Literal "acme") ]
        let engine = engineWith (System.OperationCanceledException()) grants

        let! timedOut = evaluateRead engine CancellationToken.None
        Assert.True timedOut.IsAllowed

        use source = new CancellationTokenSource()

        let cancelling =
            syncResolver (fun _ _ _ _ ->
                source.Cancel()
                source.Token.ThrowIfCancellationRequested()
                false)

        let engine =
            buildEngineWithResolver
                [ { Id = RoleId "r"; Name = "R"; Grants = grants } ]
                [ Assignment.create testPrincipal (RoleId "r") ]
                cancelling

        let! _ =
            Assert.ThrowsAnyAsync<System.OperationCanceledException>(fun () -> evaluateRead engine source.Token)

        ()
    }

[<Fact>]
let ``allowedAmongAsync rethrows the failure of a grant that covers an undecided candidate`` () =
    task {
        // Both grants' resolver calls fail, each with an error naming its marker value.
        let resolver =
            syncResolver (fun _ _ marker _ -> raise (System.TimeoutException marker.Value))

        let grants =
            [ grantOf "docs:read" (ScopeValue.marker "first")
              grantOf "docs:write" (ScopeValue.marker "second")
              grantOf "*:read" (ScopeValue.Literal "acme") ]

        let engine =
            buildEngineWithResolver
                [ { Id = RoleId "r"; Name = "R"; Grants = grants } ]
                [ Assignment.create testPrincipal (RoleId "r") ]
                resolver

        // docs:read is held through the last grant, so only docs:write is undecided.
        let! error =
            Assert.ThrowsAsync<System.TimeoutException>(fun () ->
                Engine.allowedAmongAsync engine CancellationToken.None testPrincipal [ read; write ] acme Map.empty)

        Assert.Equal("second", error.Message)
    }
