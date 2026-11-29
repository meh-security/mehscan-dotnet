# Java parity audit

The reference was Rust v0.19.0 at `29e75b008a10`. The .NET baseline was Release Native AOT at `dbe0d93`. The rule and relation directories matched byte for byte, including the 36 Java rules across 29 YAML files. The audit followed the reference scan dispatch into its Java passes and shared review inventory, including tests that build Java snippets at runtime. Those snippets exposed additional URLConnection behavior beyond the 39 fixture directories. [Language-port checklist](language-port-checklist.md) · [Reference URLConnection tests](https://github.com/meh-security/mehscan/blob/29e75b008a1084e4cac5a5e12efe5e1cb9981614/crates/engine/tests/java/java_url_connections.rs)

## Verified behaviors

| Behavior | Where the result first diverged | .NET behavior |
| --- | --- | --- |
| Spring JDBC statement creators | The lambda parameter lacked its SDK type, and the enclosing template call could capture the callback as SQL. | Bind the inferred `Connection` in typed `JdbcTemplate` and `JdbcOperations` creator overloads. Capture SQL at the inner `prepareStatement`. [Persistence and callback checks](../Mehscan/Languages/Java/JavaPersistence.cs) |
| Liquibase JDBC pattern variables | The `prepareStatement` syntax matched, but the receiver type was missing after `instanceof` narrowing. | Bind simple positive `if` patterns and negated guards with an early return or throw. Match the typed Liquibase JDBC wrapper and retain fixed query proofs. [Lexical binding](../Mehscan/Languages/Java/JavaSyntax.cs) · [JDBC receiver checks](../Mehscan/Languages/Java/JavaRules.cs) |
| `URL` reads and `URLConnection` consumers | A consumer needed a locally provable `openConnection` initializer and belonged to a narrow operation list. | Recognize direct reads and typed response, header and stream operations. Keep the existing dispatch ID for consumers linked to a local producer, capture explicit proxy policy, and defer typed consumers with an unresolved producer to Comprehensive. Construction and connection metadata remain context. [URLConnection checks](../Mehscan/Languages/Java/JavaUrlConnections.cs) |
| Spring Security fluent builder | Route and configuration checks lost the `HttpSecurity` receiver after a matcher or other fluent configuration call. | Trace the typed fluent builder, preserve chain-matcher context for scoped access, and capture CSRF and session controls on the same builder. Broad `permitAll()` gets a review when the visible configuration applies to all routes. [Spring Security checks](../Mehscan/Languages/Java/JavaWebPolicy.cs) |

## Comparison

The workloads were all 39 v0.19.0 fixture directories containing Java, the Spring Petclinic repository at `d980667952cd`, and the Apache Fineract provider module at `417d1835d8f3`. The audit compared Java observations by rule and byte range, paths by endpoint sites and state, and review entries by file, line and rule. Multiple review IDs at the same site count once. The review listings used 200-entry pages through `matching_count`. [Petclinic source](https://github.com/spring-projects/spring-petclinic/tree/d980667952cdfd9c69e87cce2efadc89938af6f0) · [Fineract provider source](https://github.com/apache/fineract/tree/417d1835d8f35c35afbddd7453209ef06db3d587/fineract-provider)

| Workload | Java file/status rows matched | Reference evidence spans matched, baseline → updated | Value sites, Rust / baseline / updated | Comprehensive sites, Rust / baseline / updated |
| --- | ---: | ---: | ---: | ---: |
| Reference fixtures | 114 | 397 of 423 → 397 of 423 | 156 / 148 / 148 | 167 / 163 / 163 |
| Spring Petclinic | 61 | 29 of 31 → 29 of 31 | 8 / 8 / 8 | 8 / 8 / 8 |
| Fineract provider | 2,725 | 190 of 296 → 212 of 296 | 227 / 235 / 238 | 227 / 423 / 435 |

The updated scanner recovered all six unmatched Fineract JDBC preparation sites. Four Liquibase migrations had fixed-text proofs. Two Spring JDBC callbacks captured the actual SQL expression and moved the unresolved question from the template call to `prepareStatement`. All five URLConnection consumers were added to Comprehensive. Fineract's scoped documentation chain records its matcher, and four chained CSRF disable calls enter Comprehensive.

The reference fixtures still share 46 of 48 path endpoint pairs and 44 pairs with the same state. Both applications produced zero Java paths in both scanners.

All 258 Release tests passed. The final Native AOT build matched the Release scan and inventory listings across the 41 workloads. The Fineract source plan linked all 11 newly deferred review IDs to six source assignments.

Fresh-process scan medians on Fineract were 1,121 ms before the changes, 1,123 ms after, and 8,345 ms for Rust. Petclinic took 114 ms for both .NET builds and 116 ms for Rust. Each build ran seven measured scans in rotating order with four workers, JSON output and a warm filesystem cache.

## Review differences

- **Authorization.** Fineract has 48 reference-only mutation markers in files that import JAX-RS. The .NET marker pass currently requires Spring MVC entrypoint evidence. JAX-RS route ownership and mutation admission are a separate coverage gap. [Java ingress](../Mehscan/Languages/Java/JavaIngress.cs) · [Mutation admission](../Mehscan/Languages/Java/Review/JavaMutationMarkers.cs)
- **Fixed SQL.** All 21 Fineract typed persistence sites absent from the baseline .NET Comprehensive queue already had raw evidence. Sixteen had explicit fixed-text operand proofs and five had known string literals. Petclinic's two Spring Data named-parameter controls anchor to the query annotations in .NET and the method declarations in Rust. All eight review sites match. [Fixed Java SQL](../Mehscan/Languages/Java/JavaFixedSql.cs) · [Repository declaration checks](../Mehscan/Languages/Java/JavaRepositoryDeclarations.cs)
- **Path state.** The reference marks two fixture paths as protected after fixed JavaScript engine selection and fixed Jackson DTO selection. .NET retains the restriction evidence and keeps both paths open. Engine selection still permits evaluation of the input, and a DTO class alone leaves mapper and deserializer policy unresolved. The two unmatched endpoint pairs use a constant getter and a same-package `Runtime` lookalike. [Dynamic code rule](../rules/code/cwe-94/dynamic-code-restriction.yml) · [Jackson checks](../Mehscan/Languages/Java/JavaSerialization.cs)
- **TLS.** Fineract's two empty trust-manager checks anchor to the empty methods in .NET and the anonymous constructions in Rust. The always-accepting hostname-verifier callback is already recorded in .NET. The separate OkHttp builder attachment is still absent. [TLS checks](../Mehscan/Languages/Java/JavaTls.cs)
- **Other API ownership.** Fineract still has unmatched servlet reads through a project request wrapper and a Spring Security callback, and four Spring Data entity deletes. The logging differences mix constant format strings, a masked password value, and an unresolved Lombok-generated logger receiver at a rendered-message call. [Java ingress](../Mehscan/Languages/Java/JavaIngress.cs) · [Repository access](../Mehscan/Languages/Java/JavaProject.cs) · [Logging checks](../Mehscan/Languages/Java/JavaWebPolicy.cs)
