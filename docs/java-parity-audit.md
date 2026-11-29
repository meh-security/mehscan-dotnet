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

## API ownership follow-up

- **JAX-RS.** Bind `jakarta.ws.rs` and `javax.ws.rs` annotations to public route handlers and capture type and method paths. Mutation reviews use the existing admission budget and continuation pages. POST reviews use evidence of a mutation or an import or upload call. PUT, PATCH and DELETE can also use the declared HTTP method. [JAX-RS entrypoints](../Mehscan/Languages/Java/JavaJaxRs.cs) · [Mutation admission](../Mehscan/Languages/Java/Review/JavaMutationMarkers.cs)
- **Servlet reads.** Recognize request wrapper ancestry in the project index and infer the request parameter of an owned Spring Security `AuthenticationDetailsSource` lambda. Fineract recovered all 11 missing reference reads. [Servlet ownership](../Mehscan/Languages/Java/JavaServletRequests.cs) · [Project index](../Mehscan/Languages/Java/JavaProject.cs)
- **Spring Data.** Record entity deletes on bound repository receivers and capture the repository declaration. Fineract added 25 entity-delete sites, including all four reference sites. [Repository access](../Mehscan/Languages/Java/JavaProject.cs)
- **Named parameters.** Resolve unescaped Java text blocks and concatenations of same-file constants in `@Query`. Emit the parameter control when an owned `@Param` matches a query slot outside comments or quoted text. Fineract recovered eight controls. A ninth reference control already had a .NET counterpart anchored to its query annotation. [Repository declaration checks](../Mehscan/Languages/Java/JavaRepositoryDeclarations.cs)
- **Logging and TLS.** Resolve the default Lombok logger on an annotated type and keep fixed format strings and fixed masking choices out of the logging review queue. Trace OkHttp fluent builders and attach the client call as context when a stable local verifier already has a review. [Logging checks](../Mehscan/Languages/Java/JavaWebPolicy.cs) · [TLS checks](../Mehscan/Languages/Java/JavaTls.cs)

With the first mutation-marker page, the Fineract inventory grew from 238 to 312 Value sites and from 435 to 510 Comprehensive sites compared with Native AOT at `273721f`. It admitted 48 mutation markers on that page. Across all five pages, the typed scanner recognized 224 mutation markers. All 48 sites from the reference's initial inventory were present by the end of page two. Two of those sites use the same annotation line and a different symbol because the reference identified a word inside a Java text block as the method name. [Marker pagination](../Mehscan/Review/Markers/ReviewMarkerInventory.cs)

All 264 Release tests passed. The final Native AOT build reproduced the prior .NET scan and all three policy listings on the 39 fixture directories and Petclinic. Fineract matched all 2,725 reference Java file-status rows and matched 231 of 296 reference evidence spans, up from 212.

With four workers and JSON output, Fineract's fresh-process scan medians were 1,079 ms baseline and 1,326 ms updated in the first run, then 1,070 ms and 1,121 ms in the repeat. Petclinic stayed near 114 ms. Each comparison used seven measured scans per build in alternating order with a warm filesystem cache. A separate profiled run showed substantial variability in aggregate parsing time and more report materialization work with the expanded evidence.

## Review differences

- **Fixed SQL.** All 21 Fineract typed persistence sites absent from the baseline .NET Comprehensive queue already had raw evidence. Sixteen had explicit fixed-text operand proofs and five had known string literals. Petclinic's two Spring Data named-parameter controls anchor to the query annotations in .NET and the method declarations in Rust. All eight review sites match. [Fixed Java SQL](../Mehscan/Languages/Java/JavaFixedSql.cs) · [Repository declaration checks](../Mehscan/Languages/Java/JavaRepositoryDeclarations.cs)
- **Path state.** The reference marks two fixture paths as protected after fixed JavaScript engine selection and fixed Jackson DTO selection. .NET retains the restriction evidence and keeps both paths open. Engine selection still permits evaluation of the input, and a DTO class alone leaves mapper and deserializer policy unresolved. The two unmatched endpoint pairs use a constant getter and a same-package `Runtime` lookalike. [Dynamic code rule](../rules/code/cwe-94/dynamic-code-restriction.yml) · [Jackson checks](../Mehscan/Languages/Java/JavaSerialization.cs)
- **TLS.** Fineract's two empty trust-manager checks anchor to the empty methods in .NET and the anonymous constructions in Rust. The .NET OkHttp review includes both the verifier callback and its builder attachment. [TLS checks](../Mehscan/Languages/Java/JavaTls.cs)
