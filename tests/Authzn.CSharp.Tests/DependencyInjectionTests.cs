using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using RealTree.Authzn.CSharp;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace RealTree.Authzn.CSharp.Tests;

public class DependencyInjectionTests
{
    private sealed class RoleStoreStub(params Role[] roles) : RoleStore
    {
        public override Task<Role?> GetRoleAsync(RoleRef id, CancellationToken cancellationToken) =>
            Task.FromResult(roles.FirstOrDefault(r => r.Id.Value == id.Value));
    }

    private sealed class AssignmentStoreStub(params Assignment[] assignments) : AssignmentStore
    {
        public override Task<IReadOnlyList<Assignment>> GetAssignmentsForPrincipalAsync(
            PrincipalRef principal,
            CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Assignment>>(
                assignments.Where(a => a.Principal.Value == principal.Value).ToList());
    }

    [Fact]
    public async Task AddAuthzn_with_builder_registers_authorizer_and_supporting_services()
    {
        var provider = new ServiceCollection()
            .AddAuthzn(b => b
                .AddRole("reader", "Reader", r => r.GrantEverywhere("docs:read"))
                .Assign("u", "reader"))
            .BuildServiceProvider();

        Assert.NotNull(provider.GetService<Authorizer>());
        Assert.NotNull(provider.GetService<global::RealTree.Authzn.AuthorizationHost>());
        Assert.NotNull(provider.GetService<global::RealTree.Authzn.AuthorizationEngine>());
        Assert.NotNull(provider.GetService<global::RealTree.Authzn.IGrantPolicyChain>());

        var decision = await provider.GetRequiredService<Authorizer>().AuthorizeAsync("u", "docs:read");
        Assert.True(decision.IsAllowed);
    }

    [Fact]
    public async Task AddAuthzn_with_custom_stores()
    {
        var role = Role.Define("reader", "Reader", r => r.GrantEverywhere("docs:read"));

        var provider = new ServiceCollection()
            .AddAuthzn(new RoleStoreStub(role), new AssignmentStoreStub(Assignment.Create("dana", "reader")))
            .BuildServiceProvider();

        var decision = await provider.GetRequiredService<Authorizer>().AuthorizeAsync("dana", "docs:read");
        Assert.True(decision.IsAllowed);
    }

    private sealed class NoRoles : RoleStore
    {
        public override Task<Role?> GetRoleAsync(RoleRef id, CancellationToken cancellationToken) =>
            Task.FromResult<Role?>(null);
    }

    private sealed class NoAssignments : AssignmentStore
    {
        public override Task<IReadOnlyList<Assignment>> GetAssignmentsForPrincipalAsync(
            PrincipalRef principal, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Assignment>>([]);
    }

    [Fact]
    public void A_second_AddAuthzn_call_throws_whichever_overloads_are_used()
    {
        Action<IServiceCollection>[] overloads =
        [
            services => services.AddAuthzn(_ => { }),
            services => services.AddAuthzn(new NoRoles(), new NoAssignments()),
            services => services.AddAuthzn<NoRoles, NoAssignments>(),
        ];

        foreach (var first in overloads)
        {
            foreach (var second in overloads)
            {
                var services = new ServiceCollection();
                first(services);
                var count = services.Count;

                Assert.Throws<InvalidOperationException>(() => second(services));
                Assert.Equal(count, services.Count);
            }
        }
    }

    [Fact]
    public async Task Removing_the_host_registration_lets_a_test_replace_the_configuration()
    {
        var services = new ServiceCollection().AddAuthzn(b => b
            .AddRole("reader", "Reader", r => r.GrantEverywhere("docs:read"))
            .Assign("alice", "reader"));

        services.RemoveAll<global::RealTree.Authzn.AuthorizationHost>();
        services.AddAuthzn(b => b
            .AddRole("writer", "Writer", r => r.GrantEverywhere("docs:write"))
            .Assign("alice", "writer"));

        var auth = services.BuildServiceProvider().GetRequiredService<Authorizer>();
        Assert.False((await auth.AuthorizeAsync("alice", "docs:read")).IsAllowed);
        Assert.True((await auth.AuthorizeAsync("alice", "docs:write")).IsAllowed);
    }

    [Fact]
    public void A_host_registered_under_a_key_does_not_count_as_an_AddAuthzn_call()
    {
        var other = global::RealTree.Authzn.AuthorizationHostModule.build(
            global::RealTree.Authzn.AuthorizationConfigModule.defaultConfig);
        var services = new ServiceCollection();
        services.AddKeyedSingleton("partner", other);
        services.AddAuthzn(_ => { });

        Assert.NotNull(services.BuildServiceProvider().GetRequiredService<Authorizer>());
    }

    private sealed class AllowPolicy : GrantPolicy
    {
        public override Task<GrantPolicyDecision> EvaluateAsync(
            GrantPolicyContext context, CancellationToken cancellationToken) =>
            Task.FromResult<GrantPolicyDecision>(new GrantPolicyDecision.Allow());
    }

    [Fact]
    public void Building_the_container_rejects_a_scoped_policy()
    {
        var validate = new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true };

        var scoped = new ServiceCollection().AddAuthzn(_ => { }).AddScoped<GrantPolicy, AllowPolicy>();
        Assert.Throws<AggregateException>(() => scoped.BuildServiceProvider(validate));

        var singleton = new ServiceCollection().AddAuthzn(_ => { }).AddSingleton<GrantPolicy, AllowPolicy>();
        Assert.NotNull(singleton.BuildServiceProvider(validate).GetRequiredService<GrantPolicyChain>());
    }
}
