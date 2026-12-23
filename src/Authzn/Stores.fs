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

    /// The RevokedAt and RevokedBy of every revoked grant, by role and key. It is kept apart from the
    /// roles so a revocation outlasts a version of the role that does not hold the grant. Read and
    /// written only under the lock.
    let mutable revocations: Map<RoleId * GrantKey, DateTimeOffset option * PrincipalId option> =
        Map.empty

    let isRevoked (metadata: GrantMetadata) =
        metadata.RevokedAt.IsSome || metadata.RevokedBy.IsSome

    /// Stores the role and records the revocation of each of its revoked grants. Call it under the
    /// lock.
    let store (role: Role) =
        for g in role.Grants do
            if isRevoked g.Metadata then
                revocations <-
                    revocations.Add((role.Id, GrantKey.forGrant g), (g.Metadata.RevokedAt, g.Metadata.RevokedBy))

        roles <- roles.Add(role.Id, role)

    let holds (key: GrantKey) (role: Role) =
        role.Grants |> List.exists (fun g -> GrantKey.forGrant g = key)

    /// Returns the role with <c>transform</c> applied to the metadata of the grants with this key.
    let mapGrant (key: GrantKey) (transform: GrantMetadata -> GrantMetadata) (role: Role) =
        { role with
            Grants =
                role.Grants
                |> List.map (fun g ->
                    if GrantKey.forGrant g = key then
                        { g with Metadata = transform g.Metadata }
                    else
                        g) }

    /// Adds the role, replacing any role with the same Id. A grant whose RevokedAt and RevokedBy are
    /// both None inherits the revocation of the grant with the same <see cref="GrantKey.forGrant"/>
    /// in any earlier version of the role, until <see cref="InMemoryGrantStore"/> or
    /// AuthorizationHost.ReinstateGrant reinstates it. Throws ArgumentException when two grants have
    /// the same permission pattern and scope, or for any other reason that
    /// <see cref="Role.validate"/> rejects the role.
    member _.Add(role: Role) =
        Role.validate role

        lock sync (fun () ->
            let grants =
                role.Grants
                |> List.map (fun g ->
                    if isRevoked g.Metadata then
                        g
                    else
                        match revocations.TryFind((role.Id, GrantKey.forGrant g)) with
                        | Some(revokedAt, revokedBy) ->
                            { g with
                                Metadata =
                                    { g.Metadata with
                                        RevokedAt = revokedAt
                                        RevokedBy = revokedBy } }
                        | None -> g)

            store { role with Grants = grants })

    /// Sets RevokedAt and RevokedBy on the grant of the role with this key, unless it is already
    /// revoked. Holds the write lock from the read to the write, so a concurrent change cannot
    /// be lost. Returns false, changing nothing, when the role does not hold a grant with this key.
    member internal _.RevokeGrant(id: RoleId, key: GrantKey, revokedBy: PrincipalId, at: DateTimeOffset) =
        lock sync (fun () ->
            match roles.TryFind id with
            | Some role when role |> holds key ->
                role
                |> mapGrant key (fun m ->
                    if isRevoked m then
                        m
                    else
                        { m with
                            RevokedAt = Some at
                            RevokedBy = Some revokedBy })
                |> store

                true
            | _ -> false)

    /// Clears the revocation of the grant with this key, under the write lock, whether or not the
    /// current version of the role holds the grant. Returns false when the role holds no grant with
    /// this key and no revocation is recorded for it.
    member internal _.ReinstateGrant(id: RoleId, key: GrantKey) =
        lock sync (fun () ->
            match roles.TryFind id with
            | Some role when role |> holds key || revocations.ContainsKey((id, key)) ->
                revocations <- revocations.Remove((id, key))

                role
                |> mapGrant key (fun m ->
                    { m with
                        RevokedAt = None
                        RevokedBy = None })
                |> store

                true
            | _ -> false)

    interface IRoleStore with
        member _.GetRoleAsync(id, _cancellationToken) = Task.FromResult(roles.TryFind id)

/// IAssignmentStore over an immutable Map from PrincipalId to that principal's assignments, which
/// GetAssignmentsForPrincipalAsync returns in the order they were added, except that Revoke moves the
/// revoked assignment to the end. Writers replace the map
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

    /// Replaces the principal's assignments of the role with one revoked assignment, so repeated
    /// assigning and revoking does not grow the list. Assignments of other roles are left as they
    /// are. Returns false, changing nothing, when the principal has no assignment of the role.
    member _.Revoke(principal: PrincipalId, role: RoleId) : bool =
        PrincipalId.validate (nameof principal) principal
        RoleId.validate (nameof role) role

        lock sync (fun () ->
            let ofRole, others = assignmentsOf principal |> List.partition (fun a -> a.Role = role)

            match ofRole with
            | first :: _ ->
                assignments <- assignments.Add(principal, others @ [ Assignment.revoke first ])
                true
            | [] -> false)

    interface IAssignmentStore with
        member _.GetAssignmentsForPrincipalAsync(principal, _cancellationToken) =
            Task.FromResult(assignmentsOf principal)

/// IGrantStore over an InMemoryRoleStore. RevokeGrantAsync and ReinstateGrantAsync replace the role
/// in roleStore with a copy in which every grant whose GrantKey.forGrant equals the key has
/// RevokedAt and RevokedBy set or cleared, under the role store's write lock, so concurrent calls
/// on grants of one role do not lose each other's changes. Reinstating also clears the revocation of
/// a grant that the current version of the role does not hold. Otherwise an unknown role or key leaves
/// the store unchanged and returns false, and a grant that is already revoked keeps its RevokedAt and
/// RevokedBy.
type InMemoryGrantStore(roleStore: InMemoryRoleStore) =

    member internal _.Revoke(roleId: RoleId, grantKey: GrantKey, revokedBy: PrincipalId, at: DateTimeOffset) =
        RoleId.validate (nameof roleId) roleId
        GrantKey.validate (nameof grantKey) grantKey
        PrincipalId.validate (nameof revokedBy) revokedBy
        roleStore.RevokeGrant(roleId, grantKey, revokedBy, at)

    member internal _.Reinstate(roleId: RoleId, grantKey: GrantKey) =
        RoleId.validate (nameof roleId) roleId
        GrantKey.validate (nameof grantKey) grantKey
        roleStore.ReinstateGrant(roleId, grantKey)

    interface IGrantStore with
        member store.RevokeGrantAsync(roleId, grantKey, revokedBy, at, _cancellationToken) =
            Task.FromResult(store.Revoke(roleId, grantKey, revokedBy, at))

        member store.ReinstateGrantAsync(roleId, grantKey, _cancellationToken) =
            Task.FromResult(store.Reinstate(roleId, grantKey))
