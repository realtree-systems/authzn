using System;
using Fs = RealTree.Authzn;

namespace RealTree.Authzn.CSharp;

/// <summary>
/// Identifies a principal (user, service, or group). Converts implicitly from <see cref="string"/>
/// so call sites can pass a plain id; <see cref="Value"/> and <see cref="ToString"/> return the id.
/// Throws <see cref="ArgumentException"/> when constructed from <see langword="null"/>, an empty
/// string, text with leading or trailing whitespace, or text that holds an invisible, text-direction
/// or control character, or when <c>default(PrincipalRef)</c> is passed to an <see cref="Authorizer"/> or builder method.
/// There is no implicit conversion back to <see cref="string"/>, so swapped arguments such as
/// <c>AuthorizeAsync(permission, principal)</c> fail to compile.
/// </summary>
public readonly record struct PrincipalRef
{
    private readonly string? _value;

    /// <summary>
    /// Creates a <see cref="PrincipalRef"/>. Throws <see cref="ArgumentException"/> when
    /// <paramref name="Value"/> is null, empty, whitespace, has leading or trailing whitespace, or
    /// holds an invisible, text-direction or control character.
    /// </summary>
    public PrincipalRef(string Value) => _value = Fs.PrincipalIdModule.create(Value).Value;

    /// <summary>The principal's id.</summary>
    public string Value
    {
        get => _value ?? string.Empty;
        init => _value = Fs.PrincipalIdModule.create(value).Value;
    }

    /// <summary>Deconstructs the reference into its <paramref name="Value"/>.</summary>
    public void Deconstruct(out string Value) => Value = this.Value;

    /// <summary>Wraps a string as a <see cref="PrincipalRef"/>.</summary>
    public static implicit operator PrincipalRef(string value) => new(value);

    /// <inheritdoc />
    public override string ToString() => Value;

    internal Fs.PrincipalId ToFs() => Fs.PrincipalIdModule.create(_value!);

    internal static PrincipalRef FromFs(Fs.PrincipalId principal) => new(principal.Value);
}

/// <summary>
/// Identifies a role. Converts implicitly from <see cref="string"/>; <see cref="Value"/> and
/// <see cref="ToString"/> return the id. Throws <see cref="ArgumentException"/> when constructed
/// from <see langword="null"/>, an empty string, text with leading or trailing whitespace, or text
/// that holds an invisible, text-direction or control character, or when <c>default(RoleRef)</c> is passed to an <see cref="Authorizer"/> or builder method.
/// There is no implicit conversion back to <see cref="string"/>, for the reason given on
/// <see cref="PrincipalRef"/>.
/// </summary>
public readonly record struct RoleRef
{
    private readonly string? _value;

    /// <summary>
    /// Creates a <see cref="RoleRef"/>. Throws <see cref="ArgumentException"/> when
    /// <paramref name="Value"/> is null, empty, whitespace, has leading or trailing whitespace, or
    /// holds an invisible, text-direction or control character.
    /// </summary>
    public RoleRef(string Value) => _value = Fs.RoleIdModule.create(Value).Value;

    /// <summary>The role's id.</summary>
    public string Value
    {
        get => _value ?? string.Empty;
        init => _value = Fs.RoleIdModule.create(value).Value;
    }

    /// <summary>Deconstructs the reference into its <paramref name="Value"/>.</summary>
    public void Deconstruct(out string Value) => Value = this.Value;

    /// <summary>Wraps a string as a <see cref="RoleRef"/>.</summary>
    public static implicit operator RoleRef(string value) => new(value);

    /// <inheritdoc />
    public override string ToString() => Value;

    internal Fs.RoleId ToFs() => Fs.RoleIdModule.create(_value!);

    internal static RoleRef FromFs(Fs.RoleId role) => new(role.Value);
}

/// <summary>
/// The stable, canonical key for a specific grant within a role: the lowercase hex SHA-256 of the
/// grant's permission pattern and scope; the condition and the metadata are not part of it. A role
/// cannot hold two grants with the same pattern and scope (<see cref="RoleBuilder.Build"/> throws),
/// so the key names one grant in a role. <see cref="Authorizer.RevokeGrant"/> and
/// <see cref="Authorizer.ReinstateGrant"/> revoke or reinstate that grant by this value without
/// rebuilding the role.
/// </summary>
public readonly record struct GrantRef
{
    private readonly string? _value;

    /// <summary>
    /// Creates a <see cref="GrantRef"/> from the 64 hex digits of a grant's key. Upper-case digits
    /// are converted to lowercase. Throws <see cref="ArgumentException"/> for any other text.
    /// </summary>
    public GrantRef(string Value) => _value = Fs.GrantKeyModule.create(Value).Value;

    /// <summary>The grant key as text.</summary>
    public string Value
    {
        get => _value ?? string.Empty;
        init => _value = Fs.GrantKeyModule.create(value).Value;
    }

    /// <summary>Deconstructs the reference into its <paramref name="Value"/>.</summary>
    public void Deconstruct(out string Value) => Value = this.Value;

    /// <inheritdoc />
    public override string ToString() => Value;

    internal Fs.GrantKey ToFs() => Fs.GrantKeyModule.create(_value!);

    internal static GrantRef FromFs(Fs.GrantKey key) => new(key.Value);
}
