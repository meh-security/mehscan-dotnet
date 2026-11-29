using System.Text;
using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class FrontendScanTests
{
    [Fact]
    public void VueProducerResearchDefersOnlyWithoutAComponentInput()
    {
        using var repo = new TestRepository();
        using var artifacts = new TestRepository();
        repo.Write("Article.vue", """
            <script setup>const markup = loadArticle();</script>
            <template><article v-html="markup"></article></template>
            """);
        repo.Write("Preview.vue", """
            <script setup>const markup = window.location.hash;</script>
            <template><article v-html="markup"></article></template>
            """);

        string path = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, path, false, null, null, null, out _);
        JsonNode?[] Entries(string selection) => ReviewBundles.InventoryList(path, new(Selection: selection))["entries"]!.AsArray()
            .Where(entry => (string?)entry?["rule_id"] == "vue-sfc-v-html-output").ToArray();
        Assert.Equal("Preview.vue", (string?)Assert.Single(Entries("value"))?["path"]);
        var deferred = Assert.Single(Entries("deferred"));
        Assert.Equal("Article.vue", (string?)deferred?["path"]);
        Assert.Equal("frontend_html_producer_research", (string?)deferred?["value_hint"]?["reason"]);
        Assert.Equal(2, Entries("comprehensive").Length);
    }

    [Fact]
    public void VueKeepsOriginalOffsetsAndDoesNotTreatInterpolationAsRawHtml()
    {
        using var repo = new TestRepository();
        const string source = """
            <script setup lang="ts">
              const title = 'Résumé 🌱';
              const markup = title;
            </script>
            <template>
              <h2>{{ title }}</h2>
              <aside>é🌱<section v-html="markup"></section></aside>
            </template>
            """;
        repo.Write("Panel.vue", source);
        var report = repo.Evidence();

        var evidence = Assert.IsType<JavaScriptEvidence>(Assert.Single(report.Evidence));
        Assert.Equal("vue-sfc-v-html-output", evidence.RuleId);
        var capture = evidence.Captures!["content"];
        Assert.Equal("markup", capture.Text);
        Assert.Equal("Panel.vue", capture.Location.Path);
        Assert.Equal(7, capture.Location.Start.Line);
        int offset = source.IndexOf("markup\"", StringComparison.Ordinal);
        Assert.Equal(Encoding.UTF8.GetByteCount(source.AsSpan(0, offset)), capture.Location.Start.ByteOffset);
        Assert.Equal("typescript", Assert.Single(report.Coverage).Language);
    }

    [Fact]
    public void EjsAnalyzesExecutableScriptsAndKeepsTheirOriginalTemplateLocation()
    {
        using var repo = new TestRepository();
        repo.Write("Preview.ejs", """
            <p>View template</p>
            <script>
              document.querySelector("#preview").innerHTML = window.location.hash;
            </script>
            """);
        repo.Write("Text.ejs", "<p><%= title %></p>");

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<JavaScriptEvidence>().ToArray();
        var sink = Assert.Single(evidence, e => e.RuleId == "javascript-browser-dom-html-output");
        Assert.Equal("window.location.hash", sink.Captures!["content"].Text);
        Assert.Equal("Preview.ejs", sink.Location.Path);
        Assert.Equal(3, sink.Location.Start.Line);
        Assert.Equal(sink.Id, Assert.Single(report.SecurityPaths!).SinkEvidenceId);
        Assert.Equal("ignored", Assert.Single(report.Coverage, f => f.Path == "Text.ejs").Status);
    }

    [Fact]
    public void ReactReviewFollowsAnImportedComponentAndItsExplicitProp()
    {
        using var repo = new TestRepository();
        repo.Write("Article.tsx", """
            import React from 'react';
            export function Article({ contents }: { contents: string }) {
                return <section dangerouslySetInnerHTML={{__html: contents}} />;
            }
            """);
        repo.Write("Preview.tsx", """
            import React from 'react';
            import { Article } from './Article';
            export function Preview() {
                const contents = '<p>Welcome</p>';
                return <Article contents={contents} />;
            }
            """);

        var review = Assert.Single(repo.Reviews()["observation_reviews"]!.AsArray())!;
        var facts = review["facts"]!.AsArray().OfType<JsonObject>().ToArray();
        var caller = Assert.Single(facts, f => (string?)f["role"] == "frontend_prop_caller_context");
        var prop = Assert.Single(facts, f => (string?)f["role"] == "frontend_component_prop_context");
        var producer = Assert.Single(facts, f => (string?)f["role"] == "frontend_prop_producer_context");
        Assert.Equal("Article.tsx", (string?)prop["location"]?["path"]);
        Assert.Equal("Preview.tsx", (string?)caller["location"]?["path"]);
        Assert.Equal("<Article contents={contents} />", (string?)caller["excerpt"]);
        Assert.Contains("'<p>Welcome</p>'", (string?)producer["excerpt"]);
    }

    [Fact]
    public void AngularReviewResolvesTheExternalTemplateAtItsOriginalPath()
    {
        using var repo = new TestRepository();
        repo.Write("widgets/card.ts", """
            import { Component } from '@angular/core';
            import { DomSanitizer } from '@angular/platform-browser';

            @Component({ selector: 'demo-card', templateUrl: './card.html' })
            export class Card {
                trust: unknown;
                constructor(private sanitizer: DomSanitizer) {}
                update(markup: string) {
                    this.trust = this.sanitizer.bypassSecurityTrustHtml(markup);
                }
            }
            """);
        repo.Write("widgets/card.html", """
            <header>Welcome</header>
            <section [innerHTML]="trust"></section>
            """);
        repo.Write("other/card.html", "<span [innerHTML]=\"trust\"></span>");

        var review = Assert.Single(repo.Reviews()["observation_reviews"]!.AsArray())!;
        var facts = review["facts"]!.AsArray().OfType<JsonObject>().ToArray();
        var component = Assert.Single(facts, f => (string?)f["role"] == "frontend_component_template_context");
        var binding = Assert.Single(facts, f => (string?)f["role"] == "frontend_template_binding_context");
        Assert.Equal("widgets/card.ts", (string?)component["location"]?["path"]);
        Assert.Equal("widgets/card.html", (string?)binding["location"]?["path"]);
        Assert.Equal(2UL, binding["location"]!["start"]!["line"]!.GetValue<ulong>());
        Assert.Equal("<section [innerHTML]=\"trust\">", (string?)binding["excerpt"]);
    }

    [Fact]
    public void IncompleteTypeScriptDoesNotHideAnIntactHtmlWrite()
    {
        using var repo = new TestRepository();
        repo.Write("preview.ts", """
            export function show(value: string) {
                document.body.innerHTML = value;
            }
            export function unfinished(
            """);

        var report = repo.Evidence();
        Assert.Equal("parse_failed", Assert.Single(report.Coverage).Status);
        var evidence = Assert.IsType<JavaScriptEvidence>(Assert.Single(report.Evidence));
        Assert.Equal("typescript-browser-dom-html-output", evidence.RuleId);
        Assert.Equal("value", evidence.Captures!["content"].Text);
        Assert.Equal(2, evidence.Location.Start.Line);
    }
}
