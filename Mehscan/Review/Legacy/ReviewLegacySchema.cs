namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static partial class LegacyMemory
    {
        private sealed record Table(string Name, string Fields, string Key, string References = "")
        {
            internal readonly string[] Columns = Fields.Split(',').Select(f => f.TrimStart().Split(' ')[0]).ToArray();
            internal string ArchiveSchema => $"CREATE TABLE IF NOT EXISTS legacy_{Name} (origin TEXT NOT NULL REFERENCES legacy_imports(origin), {Fields}, PRIMARY KEY (origin,{Key}){References})";
            internal string StagingSchema => $"CREATE TABLE {Name} ({Fields}, PRIMARY KEY ({Key}))";
        }

        // Dependency order is also the table order in the archived content digest.
        private static readonly Table[] Tables = [
            new("repositories", "id TEXT NOT NULL",
                "id"),
            new("snapshots", "id TEXT NOT NULL, repository TEXT NOT NULL, policy TEXT NOT NULL, config TEXT NOT NULL, parent TEXT",
                "id", ", FOREIGN KEY (origin, repository) REFERENCES legacy_repositories(origin, id)"),
            new("inputs", "snapshot TEXT NOT NULL, path TEXT NOT NULL, hash TEXT NOT NULL",
                "snapshot,path", ", FOREIGN KEY (origin, snapshot) REFERENCES legacy_snapshots(origin, id)"),
            new("case_records", "id TEXT NOT NULL, digest TEXT NOT NULL, subject TEXT, owner_path TEXT, actor TEXT, conditions TEXT, remainder TEXT NOT NULL",
                "id"),
            new("case_reviews", "id TEXT NOT NULL, snapshot TEXT NOT NULL, binding TEXT NOT NULL, artifact TEXT NOT NULL, closed INTEGER NOT NULL, created INTEGER NOT NULL",
                "id", ", FOREIGN KEY (origin, snapshot) REFERENCES legacy_snapshots(origin, id), FOREIGN KEY (origin, artifact) REFERENCES legacy_case_records(origin, id)"),
            new("assessment_questions", "id TEXT NOT NULL, check_id TEXT NOT NULL, question TEXT NOT NULL, route TEXT, task_kind TEXT, scope TEXT, acceptance TEXT, remainder TEXT NOT NULL",
                "id"),
            new("case_record_questions", "record TEXT NOT NULL, ordinal INTEGER NOT NULL, question TEXT NOT NULL",
                "record,ordinal", ", FOREIGN KEY (origin, record) REFERENCES legacy_case_records(origin, id), FOREIGN KEY (origin, question) REFERENCES legacy_assessment_questions(origin, id)"),
            new("check_decisions", "record TEXT NOT NULL, ordinal INTEGER NOT NULL, check_id TEXT, status TEXT, summary TEXT, next_fact TEXT, fields INTEGER NOT NULL, remainder TEXT NOT NULL",
                "record,ordinal", ", FOREIGN KEY (origin, record) REFERENCES legacy_case_records(origin, id)"),
            new("native_decisions", "record TEXT NOT NULL, ordinal INTEGER NOT NULL, review_id TEXT, decision TEXT, fields INTEGER NOT NULL, remainder TEXT NOT NULL",
                "record,ordinal", ", FOREIGN KEY (origin, record) REFERENCES legacy_case_records(origin, id)"),
            new("finding_decisions", "record TEXT NOT NULL, ordinal INTEGER NOT NULL, finding_key TEXT, question TEXT, decision TEXT, assessment_fields INTEGER NOT NULL, assessment_remainder TEXT NOT NULL, fields INTEGER NOT NULL, remainder TEXT NOT NULL",
                "record,ordinal", ", FOREIGN KEY (origin, record) REFERENCES legacy_case_records(origin, id)"),
            new("evidence_ranges", "id TEXT NOT NULL, path TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, text_field TEXT, text_artifact TEXT, source_hash TEXT, remainder TEXT NOT NULL",
                "id"),
            new("case_evidence", "record TEXT NOT NULL, section TEXT NOT NULL, owner_ordinal INTEGER NOT NULL, ordinal INTEGER NOT NULL, evidence TEXT NOT NULL",
                "record,section,owner_ordinal,ordinal", ", FOREIGN KEY (origin, record) REFERENCES legacy_case_records(origin, id), FOREIGN KEY (origin, evidence) REFERENCES legacy_evidence_ranges(origin, id)"),
            new("case_attachments", "record TEXT NOT NULL, kind TEXT NOT NULL, artifact TEXT NOT NULL",
                "record,kind", ", FOREIGN KEY (origin, record) REFERENCES legacy_case_records(origin, id)"),
            new("case_origins", "review TEXT NOT NULL, repository TEXT NOT NULL, case_id TEXT NOT NULL, owner_path TEXT NOT NULL",
                "review", ", FOREIGN KEY (origin, review) REFERENCES legacy_case_reviews(origin, id)"),
            new("case_candidates", "id TEXT NOT NULL, repository TEXT NOT NULL, case_id TEXT NOT NULL, owner_path TEXT NOT NULL, origin_review TEXT NOT NULL, proposal_key TEXT NOT NULL, status TEXT NOT NULL, current_review TEXT",
                "id", ", FOREIGN KEY (origin, origin_review) REFERENCES legacy_case_reviews(origin, id), FOREIGN KEY (origin, current_review) REFERENCES legacy_case_reviews(origin, id)"),
            new("validity_subjects", "id TEXT NOT NULL, repository TEXT NOT NULL, kind TEXT NOT NULL, subject_key TEXT NOT NULL",
                "id"),
            new("validity_facts", "id TEXT NOT NULL, subject TEXT NOT NULL, predicate TEXT NOT NULL, target TEXT NOT NULL, producer TEXT NOT NULL",
                "id"),
            new("validity_values", "id TEXT NOT NULL, body TEXT NOT NULL",
                "id"),
            new("validity_observations", "fact TEXT NOT NULL, snapshot TEXT NOT NULL, value_hash TEXT, value_id TEXT NOT NULL",
                "fact,snapshot", ", FOREIGN KEY (origin, fact) REFERENCES legacy_validity_facts(origin, id), FOREIGN KEY (origin, snapshot) REFERENCES legacy_snapshots(origin, id), FOREIGN KEY (origin, value_id) REFERENCES legacy_validity_values(origin, id)"),
            new("validity_assessments", "review TEXT NOT NULL, subject TEXT NOT NULL, contract TEXT NOT NULL, complete INTEGER NOT NULL, scope TEXT NOT NULL",
                "review", ", FOREIGN KEY (origin, review) REFERENCES legacy_case_reviews(origin, id)"),
            new("validity_inputs", "review TEXT NOT NULL, fact TEXT NOT NULL, role TEXT NOT NULL, value_hash TEXT, basis TEXT NOT NULL",
                "review,fact,role", ", FOREIGN KEY (origin, review) REFERENCES legacy_case_reviews(origin, id), FOREIGN KEY (origin, fact) REFERENCES legacy_validity_facts(origin, id), FOREIGN KEY (origin, basis) REFERENCES legacy_validity_values(origin, id)"),
            new("questions", "id TEXT NOT NULL, repository TEXT, body TEXT NOT NULL",
                "id"),
            new("question_details", "question TEXT NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL, boundary TEXT NOT NULL, scope TEXT NOT NULL, schema_version TEXT NOT NULL, operands TEXT NOT NULL, conditions TEXT NOT NULL",
                "question", ", FOREIGN KEY (origin, question) REFERENCES legacy_questions(origin, id)"),
            new("answers", "id TEXT NOT NULL, question TEXT NOT NULL, snapshot TEXT NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL",
                "id", ", FOREIGN KEY (origin, question) REFERENCES legacy_questions(origin, id), FOREIGN KEY (origin, snapshot) REFERENCES legacy_snapshots(origin, id)"),
            new("answer_details", "answer TEXT NOT NULL, digest TEXT NOT NULL, outcome TEXT NOT NULL, summary TEXT NOT NULL, provenance TEXT NOT NULL, contract TEXT NOT NULL, conditions TEXT NOT NULL, gaps TEXT NOT NULL, notes TEXT",
                "answer", ", FOREIGN KEY (origin, answer) REFERENCES legacy_answers(origin, id)"),
            new("answer_evidence", "answer TEXT NOT NULL, ordinal INTEGER NOT NULL, path TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, source_hash TEXT NOT NULL, remainder TEXT NOT NULL",
                "answer,ordinal", ", FOREIGN KEY (origin, answer) REFERENCES legacy_answers(origin, id)"),
            new("dependencies", "answer TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, fingerprint TEXT NOT NULL",
                "answer,kind,target", ", FOREIGN KEY (origin, answer) REFERENCES legacy_answers(origin, id)"),
            new("disputes", "answer TEXT NOT NULL, reason TEXT NOT NULL",
                "answer", ", FOREIGN KEY (origin, answer) REFERENCES legacy_answers(origin, id)"),
            new("case_checks", "snapshot TEXT NOT NULL, case_id TEXT NOT NULL, check_id TEXT NOT NULL, question TEXT NOT NULL, roles TEXT NOT NULL",
                "snapshot,case_id,check_id", ", FOREIGN KEY (origin, snapshot) REFERENCES legacy_snapshots(origin, id), FOREIGN KEY (origin, question) REFERENCES legacy_questions(origin, id)"),
        ];

        private static readonly Table CaseDependencies = new("case_dependencies", "review TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, role TEXT NOT NULL, fingerprint TEXT NOT NULL",
                "review,kind,target,role", ", FOREIGN KEY (origin, review) REFERENCES legacy_case_reviews(origin, id)");
    }
}
