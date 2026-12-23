using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Fs = RealTree.Authzn;

namespace RealTree.Authzn.CSharp;

/// <summary>
/// Extension methods for registering Authzn with the dependency injection container.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Runs <paramref name="configure"/> on a new <see cref="AuthorizationBuilder"/> immediately,
    /// builds it, and registers as singletons the <see cref="Authorizer"/>, the
    /// <see cref="GrantPolicyChain"/>, and the core's <c>AuthorizationHost</c>,
    /// <c>AuthorizationEngine</c> and <c>IGrantPolicyChain</c>. Throws
    /// <see cref="InvalidOperationException"/> when an <c>AddAuthzn</c> overload has already been
    /// called on <paramref name="services"/>.
    /// </summary>
    public static IServiceCollection AddAuthzn(this IServiceCollection services, Action<AuthorizationBuilder> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        EnsureFirst(services);

        var builder = new AuthorizationBuilder();
        configure(builder);
        var host = Fs.AuthorizationHostModule.build(builder.ToFsConfig());
        return Register(services, _ => host);
    }

    /// <summary>
    /// Registers an <see cref="Authorizer"/> backed by custom stores, with an optional scope
    /// resolver, and the same core singletons as the overload that takes a builder action. Throws
    /// <see cref="InvalidOperationException"/> when an <c>AddAuthzn</c> overload has already been
    /// called on <paramref name="services"/>.
    /// </summary>
    public static IServiceCollection AddAuthzn(
        this IServiceCollection services,
        RoleStore roleStore,
        AssignmentStore assignmentStore,
        ScopeValueResolver? scopeResolver = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(roleStore);
        ArgumentNullException.ThrowIfNull(assignmentStore);
        EnsureFirst(services);

        var builder = new AuthorizationBuilder()
            .UseRoleStore(roleStore)
            .UseAssignmentStore(assignmentStore);

        if (scopeResolver is not null)
        {
            builder.UseScopeResolver(scopeResolver);
        }

        var host = Fs.AuthorizationHostModule.build(builder.ToFsConfig());
        return Register(services, _ => host);
    }

    /// <summary>
    /// Registers an <see cref="Authorizer"/> over a <typeparamref name="TRoleStore"/> and a
    /// <typeparamref name="TAssignmentStore"/> that the container creates, so a store can take its
    /// own dependencies, such as an <c>IDbContextFactory</c>. Each store type is registered as a
    /// singleton unless the container already has a registration for it; the engine calls the
    /// stores from concurrent requests, so a store must not hold a scoped dependency such as a
    /// <c>DbContext</c>. It registers the same singletons as the overload that takes a builder
    /// action, but builds them when the first of them is resolved. <paramref name="configure"/> runs
    /// then, with the service provider, for example to call
    /// <see cref="AuthorizationBuilder.UseScopeResolver"/> or
    /// <see cref="AuthorizationBuilder.UseTimeProvider"/> with services from the container. Adding
    /// roles, assignments or revocations to the builder throws
    /// <see cref="InvalidOperationException"/>, because the custom stores replace the in-memory
    /// ones. Throws <see cref="InvalidOperationException"/> when an <c>AddAuthzn</c> overload has
    /// already been called on <paramref name="services"/>.
    /// </summary>
    public static IServiceCollection AddAuthzn<TRoleStore, TAssignmentStore>(
        this IServiceCollection services,
        Action<IServiceProvider, AuthorizationBuilder>? configure = null)
        where TRoleStore : RoleStore
        where TAssignmentStore : AssignmentStore
    {
        ArgumentNullException.ThrowIfNull(services);
        EnsureFirst(services);

        services.TryAddSingleton<TRoleStore>();
        services.TryAddSingleton<TAssignmentStore>();

        return Register(services, provider =>
        {
            var builder = new AuthorizationBuilder();
            configure?.Invoke(provider, builder);
            builder
                .UseRoleStore(provider.GetRequiredService<TRoleStore>())
                .UseAssignmentStore(provider.GetRequiredService<TAssignmentStore>());
            return Fs.AuthorizationHostModule.build(builder.ToFsConfig());
        });
    }

    /// <summary>
    /// Registers <typeparamref name="T"/> as a singleton write-time <see cref="GrantPolicy"/>. The
    /// <see cref="GrantPolicyChain"/> that <c>AddAuthzn</c> registers runs these policies in
    /// registration order, then any registered as <see cref="GrantPolicy"/>, and returns the first
    /// decision that is not <see cref="GrantPolicyDecision.Allow"/>, or Allow when every policy
    /// allows. The chain is a singleton, so every policy must be one too: register a policy once, by
    /// one of the two ways, and never as scoped.
    /// </summary>
    public static IServiceCollection AddGrantPolicy<T>(this IServiceCollection services)
        where T : GrantPolicy
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<Fs.IGrantPolicy, T>();
        return services;
    }

    /// <summary>
    /// Throws when AddAuthzn has already registered a host, because the container resolves only the
    /// last registration and the first configuration would be ignored without a sign. A host that the
    /// application registered under a key does not conflict.
    /// </summary>
    private static void EnsureFirst(IServiceCollection services)
    {
        if (services.Any(service => !service.IsKeyedService && service.ServiceType == typeof(Fs.AuthorizationHost)))
        {
            throw new InvalidOperationException(
                "AddAuthzn has already been called on this service collection. A second call would replace the roles, assignments, stores and settings of the first. Configure them all in one call. To replace the first deliberately, such as in a test, remove its AuthorizationHost registration before calling AddAuthzn again.");
        }
    }

    /// <summary>
    /// The core's chain over the policies registered with AddGrantPolicy or as the core's
    /// IGrantPolicy, then those registered as <see cref="GrantPolicy"/>, which would otherwise be
    /// ignored. An instance registered both ways runs once. Registered by type rather than by a
    /// factory, so the container still rejects a scoped policy at startup when ValidateOnBuild and
    /// ValidateScopes are on.
    /// </summary>
    private sealed class RegisteredPolicyChain(
        IEnumerable<Fs.IGrantPolicy> corePolicies,
        IEnumerable<GrantPolicy> policies) : Fs.IGrantPolicyChain
    {
        private readonly Fs.IGrantPolicyChain _chain = new Fs.GrantPolicyChain(
            corePolicies.Concat(policies).Distinct<Fs.IGrantPolicy>(ReferenceEqualityComparer.Instance));

        public Task<Fs.GrantPolicyDecision> EvaluateAsync(
            Fs.GrantPolicyContext context,
            CancellationToken cancellationToken) =>
            _chain.EvaluateAsync(context, cancellationToken);
    }

    private static IServiceCollection Register(
        IServiceCollection services,
        Func<IServiceProvider, Fs.AuthorizationHost> host)
    {
        services.AddSingleton<Fs.AuthorizationHost>(host);
        services.AddSingleton(provider => provider.GetRequiredService<Fs.AuthorizationHost>().Engine);
        services.AddSingleton(provider => new Authorizer(provider.GetRequiredService<Fs.AuthorizationHost>()));
        services.AddSingleton<Fs.IGrantPolicyChain, RegisteredPolicyChain>();
        services.AddSingleton(provider => new GrantPolicyChain(provider.GetRequiredService<Fs.IGrantPolicyChain>()));
        return services;
    }
}
