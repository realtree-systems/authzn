namespace RealTree.Authzn

open System
open System.Threading.Tasks

/// IRoleStore over an immutable Map from RoleId to Role. Writers replace the map under a lock and
/// readers take the current map without locking, so Add can run while other threads call
/// GetRoleAsync.
type InMemoryRoleStore() =
    let sync = obj ()

    [<VolatileField>]
    let mutable roles: Map<RoleId, Role> = Map.empty

    /// Adds the role, replacing any role with the same Id. If the replaced role had grants revoked
    /// (e.g. via <see cref="InMemoryGrantStore"/>), a grant in the new role with the same
    /// <see cref="GrantKey.forGrant"/> whose incoming RevokedAt and RevokedBy are None inherits
    /// that revocation until explicitly reinstated. Throws ArgumentException when two grants have
    /// the same permission pattern and scope (see <see cref="Role.validate"/>).
    member _.Add(role: Role) =
        Role.validate role

        lock sync (fun () ->
            let merged =
                match roles.TryFind role.Id with
                | None -> role
                | Some existing ->
                    let revokedByKey =
                        existing.Grants
                        |> List.choose (fun g ->
                            if g.Metadata.RevokedAt.IsSome || g.Metadata.RevokedBy.IsSome then
                                Some(GrantKey.forGrant g, (g.Metadata.RevokedAt, g.Metadata.RevokedBy))
                            else
                                None)
                        |> Map.ofList

                    if revokedByKey.IsEmpty then
                        role
                    else
                        let grants =
                            role.Grants
                            |> List.map (fun g ->
                                if g.Metadata.RevokedAt.IsNone && g.Metadata.RevokedBy.IsNone then
                                    match revokedByKey.TryFind(GrantKey.forGrant g) with
                                    | Some(revokedAt, revokedBy) ->
                                        { g with
                                            Metadata =
                                                { g.Metadata with
                                                    RevokedAt = revokedAt
                                                    RevokedBy = revokedBy } }
                                    | None -> g
                                else
                                    g)

                        { role with Grants = grants }

            roles <- roles.Add(role.Id, merged))

    /// Replaces the role with this id by <c>update role</c>, holding the write lock from the read to
    /// the write so a concurrent Add or Update cannot be lost. Does nothing when there is no such
    /// role.
    member internal _.Update(id: RoleId, update: Role -> Role) =
        lock sync (fun () ->
            match roles.TryFind id with
            | Some role -> roles <- roles.Add(id, update role)
            | None -> ())

    interface IRoleStore with
        member _.GetRoleAsync(id, _cancellationToken) = Task.FromResult(roles.TryFind id)

/// IAssignmentStore over an immutable Map from PrincipalId to that principal's assignments, which
/// GetAssignmentsForPrincipalAsync returns in the order they were added. Writers replace the map
/// under a lock and readers take the current map without locking, so Add and Revoke can run while
/// other threads call GetAssignmentsForPrincipalAsync.
type InMemoryAssignmentStore() =
    let sync = obj ()

    [<VolatileField>]
    let mutable assignments: Map<PrincipalId, Assignment list> = Map.empty

    let assignmentsOf (principal: PrincipalId) =
        assignments |> Map.tryFind principal |> Option.defaultValue []

    /// Appends the assignment after the principal's existing assignments. An existing assignment of
    /// the same role is kept.
    member _.Add(assignment: Assignment) =
        if isNull (box assignment) then
            nullArg (nameof assignment)

        PrincipalId.validate (nameof assignment) assignment.Principal
        RoleId.validate (nameof assignment) assignment.Role

        lock sync (fun () ->
            assignments <- assignments.Add(assignment.Principal, assignmentsOf assignment.Principal @ [ assignment ]))

    /// Sets Revoked on every assignment of the role to the principal. Does nothing when there is
    /// none.
    member _.Revoke(principal: PrincipalId, role: RoleId) =
        PrincipalId.validate (nameof principal) principal
        RoleId.validate (nameof role) role

        lock sync (fun () ->
            match assignments.TryFind principal with
            | Some existing ->
                let mutable keptRevoked = false

                let revoked =
                    existing
                    |> List.choose (fun a ->
                        let updated = if a.Role = role && not a.Revoked then Assignment.revoke a else a

                        if updated.Revoked then
                            if keptRevoked then
                                None
                            else
                                keptRevoked <- true
                                Some updated
                        else
                            Some updated)

                assignments <- assignments.Add(principal, revoked)
            | None -> ())

    interface IAssignmentStore with
        member _.GetAssignmentsForPrincipalAsync(principal, _cancellationToken) =
            Task.FromResult(assignmentsOf principal)

/// IGrantStore over an InMemoryRoleStore. RevokeGrantAsync and ReinstateGrantAsync replace the role
/// in roleStore with a copy in which every grant whose GrantKey.forGrant equals the key has
/// RevokedAt and RevokedBy set or cleared, under the role store's write lock, so concurrent calls
/// on grants of one role do not lose each other's changes. An unknown role or key leaves the store
/// unchanged, and a grant that is already revoked keeps its RevokedAt and RevokedBy.
type InMemoryGrantStore(roleStore: InMemoryRoleStore) =
    let updateGrant (role: Role) (key: GrantKey) (transform: GrantMetadata -> GrantMetadata) =
        let newGrants =
            role.Grants
            |> List.map (fun g ->
                if GrantKey.forGrant g = key then
                    { g with Metadata = transform g.Metadata }
                else
                    g)

        { role with Grants = newGrants }

    member internal _.Revoke(roleId: RoleId, grantKey: GrantKey, revokedBy: PrincipalId, at: DateTimeOffset) =
        RoleId.validate (nameof roleId) roleId
        GrantKey.validate (nameof grantKey) grantKey
        PrincipalId.validate (nameof revokedBy) revokedBy

        roleStore.Update(
            roleId,
            fun role ->
                updateGrant role grantKey (fun m ->
                    match m.RevokedAt with
                    | Some _ -> m
                    | None ->
                        { m with
                            RevokedAt = Some at
                            RevokedBy = Some revokedBy })
        )

    member internal _.Reinstate(roleId: RoleId, grantKey: GrantKey) =
        RoleId.validate (nameof roleId) roleId
        GrantKey.validate (nameof grantKey) grantKey

        roleStore.Update(
            roleId,
            fun role ->
                updateGrant role grantKey (fun m ->
                    { m with
                        RevokedAt = None
                        RevokedBy = None })
        )

    interface IGrantStore with
        member store.RevokeGrantAsync(roleId, grantKey, revokedBy, at, _cancellationToken) =
            store.Revoke(roleId, grantKey, revokedBy, at)
            Task.CompletedTask

        member store.ReinstateGrantAsync(roleId, grantKey, _cancellationToken) =
            store.Reinstate(roleId, grantKey)
            Task.CompletedTask
