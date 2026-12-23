using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.FSharp.Collections;
using Fs = RealTree.Authzn;

namespace RealTree.Authzn.CSharp;

/// <summary>
/// The set of concrete values a scope key may take for a principal: either unbounded
/// (<see cref="Any"/>) or a finite set (<see cref="Of"/>). A scope resolver's
/// <see cref="ScopeValueResolver.EnumerateScopeAsync"/> returns one for a marker, and each clause of
/// <see cref="ScopeConstraint.Restricted"/> holds one per constrained key.
/// </summary>
public abstract record ScopeValueSet
{
    private ScopeValueSet() { }

    /// <summary>
    /// Any value is admitted, but there must be one: in a clause of a
    /// <see cref="ScopeConstraint.Restricted"/>, the resource must have a value for the key, as in
    /// <c>key IS NOT NULL</c>.
    /// </summary>
    public sealed record Any : ScopeValueSet;

    /// <summary>The key is constrained to a finite set of values.</summary>
    public sealed record Of : ScopeValueSet
    {
        private readonly IReadOnlySet<string> _values = new HashSet<string>(StringComparer.Ordinal);

        /// <summary>
        /// Creates a finite value set. Throws <see cref="ArgumentNullException"/> when
        /// <paramref name="Values"/> is null, and <see cref="ArgumentException"/> when it contains
        /// a null element.
        /// </summary>
        public Of(IReadOnlySet<string> Values) => this.Values = Values;

        /// <summary>The admitted values.</summary>
        public IReadOnlySet<string> Values
        {
            get => _values;
            init => _values = CopyNonNull(value, nameof(Values));
        }

        /// <summary>Deconstructs the value set into its <paramref name="Values"/>.</summary>
        public void Deconstruct(out IReadOnlySet<string> Values) => Values = _values;
    }

    /// <summary>The value set that admits any value, an instance of <see cref="Any"/>.</summary>
    public static ScopeValueSet Anything { get; } = new Any();

    /// <summary>
    /// A value set restricted to the given values. Throws <see cref="ArgumentNullException"/> when
    /// <paramref name="values"/> is null, and <see cref="ArgumentException"/> when it contains a
    /// null element.
    /// </summary>
    public static ScopeValueSet From(IEnumerable<string> values) => new Of(CopyNonNull(values, nameof(values)));

    private static HashSet<string> CopyNonNull(IEnumerable<string> values, string paramName)
    {
        ArgumentNullException.ThrowIfNull(values, paramName);
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in values)
        {
            if (item is null)
            {
                throw new ArgumentException("A scope value set cannot contain null.", paramName);
            }

            set.Add(item);
        }

        return set;
    }

    internal Fs.ScopeValueSet ToFs() => this switch
    {
        Any => Fs.ScopeValueSet.AnyValue,
        Of of => Fs.ScopeValueSet.NewValues(SetModule.OfSeq(of.Values)),
        _ => throw new InvalidOperationException($"Unknown ScopeValueSet '{this}'."),
    };

    internal static ScopeValueSet FromFs(Fs.ScopeValueSet value) => value switch
    {
        { IsAnyValue: true } => Anything,
        Fs.ScopeValueSet.Values values => new Of(values.Item.ToHashSet()),
        _ => throw new InvalidOperationException($"Unmapped RealTree.Authzn.ScopeValueSet case '{value}'."),
    };
}

/// <summary>
/// The set of resources a principal may act on for a permission, produced by
/// <see cref="Authorizer.VisibleScopeAsync"/> so the caller can push it into a query.
/// <see cref="Everything"/> means no restriction; <see cref="Nothing"/> means no access;
/// <see cref="Restricted"/> holds one clause per contributing grant. A resource is admitted when it
/// satisfies any clause, and satisfies a clause when it has a value for each key in the clause and
/// that value is in the key's <see cref="ScopeValueSet"/>. A key absent from a clause is unconstrained for it.
/// </summary>
public abstract record ScopeConstraint
{
    private ScopeConstraint() { }

    /// <summary>The principal may act on every resource.</summary>
    public sealed record Everything : ScopeConstraint;

    /// <summary>The principal may act on no resource.</summary>
    public sealed record Nothing : ScopeConstraint;

    /// <summary>A union of conjunctive clauses; a resource is admitted when it satisfies any one of them.</summary>
    public sealed record Restricted(IReadOnlyList<IReadOnlyDictionary<string, ScopeValueSet>> Clauses) : ScopeConstraint;

    internal static ScopeConstraint FromFs(Fs.ScopeConstraint constraint) => constraint switch
    {
        { IsEverything: true } => new Everything(),
        { IsNothing: true } => new Nothing(),
        Fs.ScopeConstraint.Restricted restricted => new Restricted(
            restricted.Item
                .Select(clause => (IReadOnlyDictionary<string, ScopeValueSet>)
                    clause.ToDictionary(kv => kv.Key, kv => ScopeValueSet.FromFs(kv.Value)))
                .ToList()),
        _ => throw new InvalidOperationException($"Unmapped RealTree.Authzn.ScopeConstraint case '{constraint}'."),
    };
}
