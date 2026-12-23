using System;
using System.Collections.Generic;
using Microsoft.FSharp.Collections;
using Fs = RealTree.Authzn;

namespace RealTree.Authzn.CSharp;

/// <summary>
/// A request to evaluate: can <see cref="Principal"/> perform <see cref="Permission"/> in
/// <see cref="Scope"/>, given <see cref="Attributes"/>? Construct one and pass it to
/// <see cref="Authorizer.AuthorizeAsync(AuthorizationRequest, System.Threading.CancellationToken)"/>,
/// or call the <c>Authorizer.AuthorizeAsync(principal, permission, ...)</c> overload, which builds
/// one from a permission string.
/// </summary>
public sealed class AuthorizationRequest
{
    private readonly FSharpMap<string, string> _scopeMap;
    private readonly FSharpMap<string, object> _attributesMap;

    /// <summary>The principal requesting access.</summary>
    public PrincipalRef Principal { get; }

    /// <summary>The permission being requested.</summary>
    public Permission Permission { get; }

    /// <summary>
    /// The scope values of the resource acted on, by key (for example its tenant). A grant matches
    /// only when every key in its grant scope is present here with a matching value, so an empty
    /// scope matches only grants whose grant scope is empty.
    /// </summary>
    public IReadOnlyDictionary<string, string> Scope { get; }

    /// <summary>The runtime attributes passed to a grant's ABAC condition.</summary>
    public IReadOnlyDictionary<string, object> Attributes { get; }

    /// <summary>
    /// Creates an authorization request, snapshotting <paramref name="scope"/> and
    /// <paramref name="attributes"/> with ordinal key comparison. Throws
    /// <see cref="ArgumentNullException"/> when <paramref name="permission"/> is
    /// <see langword="null"/>, and <see cref="ArgumentException"/> when <paramref name="principal"/>
    /// is default/invalid or <paramref name="scope"/> / <paramref name="attributes"/> holds a null
    /// key, null scope value, or duplicate key. A <see langword="null"/> <paramref name="scope"/>
    /// or <paramref name="attributes"/> becomes an empty dictionary, so a condition should require
    /// the attributes it depends on (see <see cref="RoleBuilder.GrantIf"/>).
    /// </summary>
    public AuthorizationRequest(
        PrincipalRef principal,
        Permission permission,
        IReadOnlyDictionary<string, string>? scope = null,
        IReadOnlyDictionary<string, object>? attributes = null)
    {
        ArgumentNullException.ThrowIfNull(permission);
        _ = principal.ToFs();
        _scopeMap = Interop.ToStringMap(scope);
        _attributesMap = Interop.ToObjectMap(attributes);
        Principal = principal;
        Permission = permission;
        Scope = _scopeMap.IsEmpty ? Interop.EmptyScope : Interop.FromStringMap(_scopeMap);
        Attributes = _attributesMap.IsEmpty ? Interop.EmptyAttributes : _attributesMap;
    }

    /// <summary>
    /// Returns a copy of this request with the given scope. Throws
    /// <see cref="ArgumentNullException"/> when <paramref name="scope"/> is <see langword="null"/>.
    /// </summary>
    public AuthorizationRequest WithScope(IReadOnlyDictionary<string, string> scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return new(Principal, Permission, scope, Attributes);
    }

    /// <summary>
    /// Returns a copy of this request with the given attributes. Throws
    /// <see cref="ArgumentNullException"/> when <paramref name="attributes"/> is
    /// <see langword="null"/>, so attributes that failed to load are not taken for none.
    /// </summary>
    public AuthorizationRequest WithAttributes(IReadOnlyDictionary<string, object> attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        return new(Principal, Permission, Scope, attributes);
    }

    internal Fs.AuthorizationRequest ToFs()
    {
        var request = Fs.AuthorizationRequestModule.create(Principal.ToFs(), Permission.ToFs());
        request = Fs.AuthorizationRequestModule.withScope(_scopeMap, request);
        request = Fs.AuthorizationRequestModule.withAttributes(_attributesMap, request);
        return request;
    }
}
