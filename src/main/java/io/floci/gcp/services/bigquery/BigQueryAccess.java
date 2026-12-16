package io.floci.gcp.services.bigquery;

import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.services.bigquery.model.DatasetAccessEntry;
import io.floci.gcp.services.bigquery.model.StoredJob;
import io.floci.gcp.services.iam.IamPrincipalResolver;
import io.floci.gcp.services.iam.authorization.IamAuthorizationService;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import io.floci.gcp.services.iam.authorization.IamRequestIdentity;
import io.quarkus.arc.Arc;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

/**
 * The checks BigQuery makes against what a request touches rather than what its path names: the tables a job reads
 * and writes, the statements it runs, and the datasets and jobs a caller may see. A {@link Caller} is captured on
 * the request's thread when the job starts, so every check of the job evaluates the caller that started it.
 * Without IAM enforcement, or for a caller enforce mode does not evaluate, every check passes.
 */
@ApplicationScoped
public class BigQueryAccess {

    /**
     * The credential of a request and the identity BigQuery records as a job's {@code user_email}, set only for a
     * caller whose policies are evaluated.
     */
    public record Caller(String authorization, String email) {
        static final Caller UNEVALUATED = new Caller(null, null);

        boolean evaluated() {
            return email != null;
        }
    }

    private final IamAuthorizationService authorization;
    private final BigQueryIamAuthorizationAdapter adapter;
    private final IamPrincipalResolver principals;
    private final IamRequestIdentity identity;

    @Inject
    public BigQueryAccess(IamAuthorizationService authorization, BigQueryIamAuthorizationAdapter adapter,
            IamPrincipalResolver principals, IamRequestIdentity identity) {
        this.authorization = authorization;
        this.adapter = adapter;
        this.principals = principals;
        this.identity = identity;
    }

    /** The current REST request's caller. */
    public Caller caller() {
        if (!Arc.container().requestContext().isActive()) {
            return Caller.UNEVALUATED;
        }
        String credential = identity.authorization();
        if (!authorization.applies(credential, adapter)) {
            return Caller.UNEVALUATED;
        }
        String member = principals.resolve(credential).principal().member();
        if (member == null) {
            return Caller.UNEVALUATED;
        }
        boolean account = member.startsWith("serviceAccount:") || member.startsWith("user:");
        return new Caller(credential, account ? member.substring(member.indexOf(':') + 1) : member);
    }

    /** Checks {@code permission} on a project, dataset or table, answering BigQuery's denial. */
    public void require(Caller caller, String permission, String resource) {
        if (caller.evaluated()) {
            authorization.authorize(caller.authorization(), adapter,
                    new IamPermissionCheck(permission, adapter.target(resource)));
        }
    }

    /**
     * A query reading a table or view needs {@code bigquery.tables.getData} on it, and is refused with the message
     * BigQuery gives a query, not the one of {@code tabledata.list}. A table or view that the query of
     * {@code view} reads is also readable when the table's dataset authorizes that view: "Queries executed against
     * that view will have read access to views/tables/routines in this dataset"
     * (https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/datasets).
     */
    public void requireQueryRead(Caller caller, String project, String dataset, String table,
            SqlDialectTranslator.TableRef view) {
        if (caller.evaluated() && !holds(caller, "bigquery.tables.getData",
                "projects/" + project + "/datasets/" + dataset + "/tables/" + table)
                && (view == null || !adapter.authorizesView(project, dataset, view.datasetId(), view.tableId()))) {
            String name = project + ":" + dataset + "." + table;
            throw GcpException.permissionDenied("Access Denied: Table " + name
                    + ": User does not have permission to query table " + name + ", or perhaps it does not exist.")
                    .withReason("accessDenied");
        }
    }

    /**
     * Changing a view's query needs {@code bigquery.datasets.update} on each dataset the new query reads directly
     * that authorizes the view by name: "To update an authorized view's SQL query: the bigquery.datasets.update
     * permission on each dataset that the query directly references and that individually authorizes the view"
     * (https://docs.cloud.google.com/bigquery/docs/authorized-views). A {@code dataset} entry for the view's
     * dataset asks nothing more: "Updating a view in an authorized dataset requires the same permissions as
     * updating a standard view" (https://docs.cloud.google.com/bigquery/docs/updating-views).
     */
    public void requireViewQueryChange(Caller caller, String project, String viewDataset, String viewTable,
            Set<SqlDialectTranslator.TableRef> references) {
        if (!caller.evaluated()) {
            return;
        }
        Set<String> datasets = new TreeSet<>();
        for (SqlDialectTranslator.TableRef reference : references) {
            if (reference.datasetId() != null) {
                datasets.add(reference.datasetId());
            }
        }
        for (String dataset : datasets) {
            if (adapter.authorizesViewIndividually(project, dataset, viewDataset, viewTable)) {
                require(caller, "bigquery.datasets.update", "projects/" + project + "/datasets/" + dataset);
            }
        }
    }

    /**
     * A caller's own jobs need {@code bigquery.jobs.create} on the project, another user's jobs
     * {@code othersPermission} ("bigquery.jobs.create on the project to run or repeat a job and list your jobs").
     */
    public void requireJob(Caller caller, StoredJob job, String othersPermission) {
        if (!caller.evaluated()) {
            return;
        }
        String project = "projects/" + job.getProjectId();
        require(caller, caller.email().equals(job.getUserEmail()) ? "bigquery.jobs.create" : othersPermission,
                project);
    }

    /** Every job with {@code bigquery.jobs.list}; the caller's own with {@code bigquery.jobs.create}. */
    public List<StoredJob> visibleJobs(Caller caller, String project, List<StoredJob> jobs) {
        if (!caller.evaluated() || holds(caller, "bigquery.jobs.list", "projects/" + project)) {
            return jobs;
        }
        require(caller, "bigquery.jobs.create", "projects/" + project);
        return jobs.stream().filter(job -> caller.email().equals(job.getUserEmail())).toList();
    }

    /** The datasets the caller may get: datasets.list lists only those. */
    public <T> List<T> visibleDatasets(Caller caller, String project, List<T> datasets,
            Function<T, String> datasetId) {
        if (!caller.evaluated()) {
            return datasets;
        }
        return datasets.stream().filter(dataset -> holds(caller, "bigquery.datasets.get",
                "projects/" + project + "/datasets/" + datasetId.apply(dataset))).toList();
    }

    /** The permissions of {@code requested} the caller holds on a table, for tables.testIamPermissions. */
    public List<String> testTablePermissions(String table, List<String> requested) {
        return authorization.testCurrentPermissions(adapter, adapter.target(table), requested);
    }

    /**
     * BigQuery's default access entries for a dataset an evaluated caller creates without any: the project's
     * readers, writers and owners, and the creator as an owner. Null for other callers, whose datasets keep what
     * they were given.
     */
    public List<DatasetAccessEntry> defaultAccess(Caller caller) {
        if (!caller.evaluated()) {
            return null;
        }
        List<DatasetAccessEntry> entries = new ArrayList<>(BigQueryIamAuthorizationAdapter.defaultAccess());
        DatasetAccessEntry creator = new DatasetAccessEntry();
        creator.setRole("OWNER");
        creator.setUserByEmail(caller.email());
        entries.add(creator);
        return entries;
    }

    private boolean holds(Caller caller, String permission, String resource) {
        return !authorization.testPermissions(caller.authorization(), adapter, adapter.target(resource),
                List.of(permission)).isEmpty();
    }
}
