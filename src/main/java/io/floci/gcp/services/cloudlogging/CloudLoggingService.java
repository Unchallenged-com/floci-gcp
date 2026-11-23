package io.floci.gcp.services.cloudlogging;

import com.google.cloud.audit.AuthorizationInfo.PermissionType;
import io.floci.core.storage.StorageBackend;
import io.floci.core.storage.StorageFactory;
import io.floci.gcp.config.EmulatorConfig;
import io.floci.gcp.core.common.GcpException;
import io.floci.gcp.core.common.PageToken;
import io.floci.gcp.core.common.ProjectRegistry;
import io.floci.gcp.core.common.ServiceDescriptor;
import io.floci.gcp.core.common.ServiceProtocol;
import io.floci.gcp.core.common.ServiceRegistry;
import io.floci.gcp.lifecycle.GrpcServerManager;
import io.floci.gcp.services.cloudlogging.model.StoredLogEntry;
import io.floci.gcp.services.iam.IamResource;
import io.floci.gcp.services.iam.authorization.AuditTrail;
import io.floci.gcp.services.iam.authorization.AuditedMethod;
import io.floci.gcp.services.iam.authorization.IamAuthorizationService;
import io.floci.gcp.services.iam.authorization.IamPermissionCheck;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import tools.jackson.core.type.TypeReference;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@ApplicationScoped
public class CloudLoggingService {

    private static final Logger LOG = Logger.getLogger(CloudLoggingService.class);
    private static final String PRIVATE_LOG_ENTRIES_LIST = "logging.privateLogEntries.list";
    private static final List<String> LIST_PERMISSIONS = List.of("logging.logEntries.list",
            PRIVATE_LOG_ENTRIES_LIST, "logging.views.access");
    private static final String DATA_ACCESS_LOG_ID = "cloudaudit.googleapis.com/data_access";
    private static final Pattern CONTAINER =
            Pattern.compile("(?:projects|organizations|folders|billingAccounts)/[^/]+");
    private static final Pattern VIEW = Pattern.compile(CONTAINER.pattern()
            + "/locations/[^/]+/buckets/[^/]+/views/[^/]+");
    /** entries.list pageSize: "Default is 50. If the value is negative, the request is rejected." */
    private static final int DEFAULT_PAGE_SIZE = 50;
    private static final Duration MAX_AHEAD_OF_RECEIPT = Duration.ofHours(24);

    private final StorageBackend<String, StoredLogEntry> entryStore;
    private final AtomicLong sequence = new AtomicLong(0);

    private final ServiceRegistry serviceRegistry;
    private final EmulatorConfig config;
    private final GrpcServerManager grpcServerManager;
    private final CloudLoggingSinkService sinkService;
    private final CloudLoggingBucketService bucketService;
    private final CloudLoggingMetricService metricService;
    private final ProjectRegistry projects;
    private final Instance<IamAuthorizationService> authorization;
    private final CloudLoggingIamAuthorizationAdapter iamAdapter;
    private final Instance<AuditTrail> auditTrail;

    @Inject
    public CloudLoggingService(ServiceRegistry serviceRegistry, EmulatorConfig config,
            StorageFactory storageFactory, GrpcServerManager grpcServerManager, CloudLoggingSinkService sinkService,
            CloudLoggingBucketService bucketService, CloudLoggingMetricService metricService, ProjectRegistry projects,
            Instance<IamAuthorizationService> authorization, CloudLoggingIamAuthorizationAdapter iamAdapter,
            Instance<AuditTrail> auditTrail) {
        this.serviceRegistry = serviceRegistry;
        this.config = config;
        this.grpcServerManager = grpcServerManager;
        this.sinkService = sinkService;
        this.bucketService = bucketService;
        this.metricService = metricService;
        this.projects = projects;
        this.authorization = authorization;
        this.iamAdapter = iamAdapter;
        this.auditTrail = auditTrail;
        this.entryStore = storageFactory.createGlobal("cloudlogging-entries", "cloudlogging-entries.json",
                new TypeReference<Map<String, StoredLogEntry>>() {});
    }

    CloudLoggingService(StorageBackend<String, StoredLogEntry> entryStore) {
        this(entryStore, null);
    }

    CloudLoggingService(StorageBackend<String, StoredLogEntry> entryStore, ProjectRegistry projects) {
        this.entryStore = entryStore;
        this.projects = projects;
        this.serviceRegistry = null;
        this.config = null;
        this.grpcServerManager = null;
        this.sinkService = null;
        this.bucketService = null;
        this.metricService = null;
        this.authorization = null;
        this.iamAdapter = null;
        this.auditTrail = null;
    }

    void onStart(@Observes StartupEvent ev) {
        serviceRegistry.register(ServiceDescriptor.builder("logging")
                .enabled(config.services().logging().enabled())
                .storageKey("logging")
                .protocol(ServiceProtocol.GRPC)
                .resourceClasses(CloudLoggingController.class, CloudLoggingConfigController.class,
                        CloudLoggingConfigHttpController.class, CloudLoggingBucketHttpController.class,
                        CloudLoggingParentBucketHttpController.class,
                        CloudLoggingMetricsController.class,
                        CloudLoggingMetricsHttpController.class)
                .api("logging.googleapis.com", "Cloud Logging API", CloudLoggingHttpController.class)
                .usageAdapter(new CloudLoggingServiceUsageAdapter())
                .build());
        grpcServerManager.bind(new CloudLoggingController(this));
        if (config.services().logging().enabled()) {
            grpcServerManager.bind(new CloudLoggingConfigController(sinkService, bucketService));
            grpcServerManager.bind(new CloudLoggingMetricsController(metricService));
        }
    }

    // ── Write ────────────────────────────────────────────────────────────────

    public void writeLogEntries(String defaultLogName, String defaultResourceType,
            Map<String, String> defaultResourceLabels, Map<String, String> defaultLabels,
            List<StoredLogEntry> entries, boolean dryRun) {
        write(defaultLogName, defaultResourceType, defaultResourceLabels, defaultLabels, entries, dryRun, false);
    }

    /** Writes the audit recorder's own entries, the only writer of {@code cloudaudit.googleapis.com} logs. */
    void writeAuditEntries(List<StoredLogEntry> entries) {
        write(null, null, null, null, entries, false, true);
    }

    private void write(String defaultLogName, String defaultResourceType,
            Map<String, String> defaultResourceLabels, Map<String, String> defaultLabels,
            List<StoredLogEntry> entries, boolean dryRun, boolean audit) {
        if (entries.isEmpty()) {
            throw GcpException.invalidArgument("WriteLogEntries requires at least one entry");
        }
        for (StoredLogEntry entry : entries) {
            String logName = blankToNull(entry.getLogName()) != null ? entry.getLogName() : defaultLogName;
            if (blankToNull(logName) == null) {
                throw GcpException.invalidArgument(
                        "Log entry is missing a log_name and no default log_name was provided");
            }
            entry.setLogName(canonical(logName));
            if (!audit && isAuditLog(logName)) {
                throw GcpException.invalidArgument("Log entries cannot be written to the audit log " + logName);
            }

            if (entry.getResourceType() == null) {
                entry.setResourceType(defaultResourceType != null ? defaultResourceType : "global");
                if (entry.getResourceLabels() == null) {
                    entry.setResourceLabels(defaultResourceLabels);
                }
            }

            entry.setLabels(mergeLabels(defaultLabels, entry.getLabels()));

            if (blankToNull(entry.getInsertId()) == null) {
                entry.setInsertId(UUID.randomUUID().toString());
            }
            String now = Instant.now().toString();
            entry.setReceiveTimestamp(now);
            if (blankToNull(entry.getTimestamp()) == null) {
                entry.setTimestamp(now);
            }
            entry.setSequence(sequence.incrementAndGet());
        }

        if (dryRun) {
            LOG.debugf("writeLogEntries dryRun=true validated %d entries", entries.size());
            return;
        }
        Map<String, Map<String, Predicate<StoredLogEntry>>> routes = new HashMap<>();
        Map<String, CloudLoggingBucketService.Retention> retentions = new HashMap<>();
        for (StoredLogEntry entry : entries) {
            if (tooFarAhead(entry)) {
                continue;
            }
            String project = owningContainer(entry.getLogName());
            if (project == null || sinkService == null || bucketService == null) {
                entryStore.put(key(entry), entry);
                continue;
            }
            List<String> buckets = new ArrayList<>();
            routes.computeIfAbsent(project, sinkService::systemBucketRoutes).forEach((bucketId, routed) -> {
                if (routed.test(entry) && retention(retentions, project, bucketId).retains(entryInstant(entry),
                        Instant.parse(entry.getReceiveTimestamp()))) {
                    buckets.add(bucketId);
                }
            });
            // Entries no system sink routes are not stored; the project's other sinks and log-based metrics,
            // "calculated from both included and excluded logs", still receive them.
            if (!buckets.isEmpty()) {
                entry.setBuckets(buckets);
                entryStore.put(key(entry), entry);
            }
        }
        if (sinkService != null) {
            recordSinkErrors(sinkService.exportEntries(entries));
        }
        if (metricService != null) {
            metricService.record(entries);
        }
        LOG.debugf("writeLogEntries stored %d entries", entries.size());
    }

    /**
     * Writes one {@code logging.googleapis.com/sink_error} entry per failed delivery, shaped as the documented
     * example (https://docs.cloud.google.com/logging/docs/export/troubleshoot): a {@code logging_sink} resource, the
     * {@code LoggingSinkConfigErrorV2} labels, severity ERROR and a text payload naming the error code. They are
     * stored only, never routed again, so a failing sink cannot feed itself. A sink created under a project number
     * writes under the project's ID, as Logging names a project's logs {@code projects/[PROJECT_ID]/logs/[LOG_ID]}
     * (https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry).
     */
    private void recordSinkErrors(List<CloudLoggingSinkService.SinkError> errors) {
        for (CloudLoggingSinkService.SinkError error : errors) {
            if (!error.parent().startsWith("projects/")) {
                continue;
            }
            String parent = projects.canonicalProjectName(error.parent());
            String project = parent.substring("projects/".length());
            StoredLogEntry entry = new StoredLogEntry();
            entry.setLogName(parent + "/logs/logging.googleapis.com%2Fsink_error");
            entry.setResourceType("logging_sink");
            entry.setResourceLabels(Map.of("destination", error.destination(), "name", error.sinkId(),
                    "project_id", project));
            entry.setLabels(Map.of("activity_type_name", "LoggingSinkConfigErrorV2", "destination", error.destination(),
                    "error_code", error.errorCode(), "error_detail", "", "sink_id", error.sinkId()));
            entry.setSeverity("ERROR");
            entry.setTextPayload("Cloud Logging sink configuration error in " + project + ", sink " + error.sinkId()
                    + ": " + error.errorCode() + " ()");
            String now = Instant.now().toString();
            entry.setInsertId(UUID.randomUUID().toString());
            entry.setTimestamp(now);
            entry.setReceiveTimestamp(now);
            entry.setSequence(sequence.incrementAndGet());
            entryStore.put(key(entry), entry);
        }
    }

    // ── Read ─────────────────────────────────────────────────────────────────

    public PageToken.Page<StoredLogEntry> listLogEntries(List<String> resourceNames, String filter,
            String orderBy, int pageSize, String pageToken) {
        audit(resourceNames, filter, orderBy, pageSize, pageToken);
        if (resourceNames == null || resourceNames.isEmpty()) {
            throw GcpException.invalidArgument("ListLogEntries requires at least one resource name");
        }
        resourceNames.forEach(CloudLoggingService::requireContainer);
        if (pageSize < 0) {
            throw GcpException.invalidArgument("pageSize must not be negative");
        }
        Predicate<StoredLogEntry> readable = authorizeList(resourceNames);
        Predicate<StoredLogEntry> filterPredicate = SinkLogEntryFilter.parse(filter);
        List<String> prefixes = resourceNames.stream().map(r -> canonical(r) + "/logs/").collect(Collectors.toList());
        Map<String, CloudLoggingBucketService.Retention> retentions = new HashMap<>();

        // "Entries with equal timestamps are returned in order of their insertId values."
        Comparator<StoredLogEntry> comparator = Comparator
                .comparing(CloudLoggingService::entryInstant)
                .thenComparing(StoredLogEntry::getInsertId, Comparator.nullsFirst(Comparator.naturalOrder()))
                .thenComparingLong(StoredLogEntry::getSequence);
        if (orderBy != null && orderBy.toLowerCase().contains("desc")) {
            comparator = comparator.reversed();
        }

        List<StoredLogEntry> matched = entryStore.scan(k -> true).stream()
                .filter(e -> prefixes.stream().anyMatch(p -> e.getLogName().startsWith(p)))
                .filter(filterPredicate)
                .filter(entry -> retained(entry, retentions))
                .filter(readable)
                .sorted(comparator)
                .collect(Collectors.toList());

        return PageToken.paginate(matched, pageSize == 0 ? DEFAULT_PAGE_SIZE : pageSize, pageToken);
    }

    /**
     * entries.list reads from "resource containers or specific LogViews"
     * (https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list). A view shows the entries its
     * filter selects from its log bucket (https://docs.cloud.google.com/logging/docs/logs-views), and the emulator has
     * no log buckets: a view name is refused rather than answered with an empty page.
     */
    private static void requireContainer(String resourceName) {
        if (resourceName != null && CONTAINER.matcher(resourceName).matches()) {
            return;
        }
        if (resourceName != null && VIEW.matcher(resourceName).matches()) {
            throw GcpException.unimplemented("Listing log entries through a log view is not supported: "
                    + resourceName);
        }
        throw GcpException.invalidArgument("Invalid resource name: " + resourceName);
    }

    /**
     * In enforce mode, entries.list needs "one or more of the following IAM permissions on the specified resource
     * resourceNames: logging.logEntries.list, logging.privateLogEntries.list, logging.views.access"
     * (https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list); a caller without one of them
     * on one of the resources is refused. Data Access audit entries are private logs: Logs Viewer "lets a principal
     * access all log data stored in the _Required and _Default log buckets, except for data access logs", which
     * need the Private Logs Viewer role (https://docs.cloud.google.com/logging/docs/access-control), so they are
     * left out for a caller without logging.privateLogEntries.list on their resource. Returns the entries the
     * caller may read.
     */
    private Predicate<StoredLogEntry> authorizeList(List<String> resourceNames) {
        if (authorization == null || !authorization.isResolvable() || !authorization.get().enabled()) {
            return entry -> true;
        }
        Set<String> privateParents = new HashSet<>();
        for (String resourceName : resourceNames) {
            IamResource target = iamAdapter.entriesResource(canonical(resourceName));
            List<String> granted = authorization.get().testCurrentPermissions(iamAdapter, target, LIST_PERMISSIONS);
            if (granted.isEmpty()) {
                throw iamAdapter.permissionDenied(new IamPermissionCheck(LIST_PERMISSIONS.getFirst(), target));
            }
            if (granted.contains(PRIVATE_LOG_ENTRIES_LIST)) {
                privateParents.add(target.name() + "/logs/");
            }
        }
        return entry -> !DATA_ACCESS_LOG_ID.equals(SinkLogEntryFilter.decodedLogId(entry.getLogName()))
                || privateParents.stream().anyMatch(parent -> entry.getLogName().startsWith(parent));
    }

    /**
     * ListLogEntries is a Data Access (DATA_READ) method of https://docs.cloud.google.com/logging/docs/audit-logging,
     * recorded once per project it reads, before the call runs so a refused or invalid call is recorded too. The
     * entry names an {@code audited_resource}, the monitored resource "A Google Cloud resource that produces an
     * audit log" (https://docs.cloud.google.com/logging/docs/api/v2/resource-list).
     */
    private void audit(List<String> resourceNames, String filter, String orderBy, int pageSize, String pageToken) {
        if (auditTrail == null || !auditTrail.isResolvable() || resourceNames == null) {
            return;
        }
        String method = "google.logging.v2.LoggingServiceV2.ListLogEntries";
        for (String resource : resourceNames) {
            if (resource == null || !resource.matches("projects/[^/]+")) {
                continue;
            }
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("@type", "type.googleapis.com/google.logging.v2.ListLogEntriesRequest");
            request.put("resourceNames", List.copyOf(resourceNames));
            if (filter != null && !filter.isEmpty()) {
                request.put("filter", filter);
            }
            if (orderBy != null && !orderBy.isEmpty()) {
                request.put("orderBy", orderBy);
            }
            if (pageSize != 0) {
                request.put("pageSize", pageSize);
            }
            if (pageToken != null && !pageToken.isEmpty()) {
                request.put("pageToken", pageToken);
            }
            Map<String, String> labels = new LinkedHashMap<>();
            labels.put("method", method);
            labels.put("project_id", resource.substring("projects/".length()));
            labels.put("service", "logging.googleapis.com");
            auditTrail.get().record(new AuditedMethod("logging.googleapis.com", method, resource, resource,
                    "audited_resource", labels, request, null, PermissionType.DATA_READ),
                    List.of(new IamPermissionCheck("logging.logEntries.list", IamResource.project(resource))));
        }
    }

    /**
     * entries.list: "Log entries with timestamps that are more than the logs retention period in the past [...] will
     * not be available" (https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/write). An entry is
     * listed while one of the buckets it is stored in retains it.
     */
    private boolean retained(StoredLogEntry entry, Map<String, CloudLoggingBucketService.Retention> retentions) {
        if (entry.getBuckets() == null || bucketService == null) {
            return true;
        }
        String project = owningContainer(entry.getLogName());
        Instant received = Instant.parse(entry.getReceiveTimestamp());
        return entry.getBuckets().stream().anyMatch(bucketId ->
                retention(retentions, project, bucketId).retains(entryInstant(entry), received));
    }

    /**
     * "Incoming log entries with timestamps that are [...] more than 24 hours in the future are discarded"
     * (https://docs.cloud.google.com/logging/docs/routing/overview): no bucket stores them, so they "will not be
     * available when calling entries.list. However, those log entries can still be exported with LogSinks"
     * (https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/write).
     */
    private static boolean tooFarAhead(StoredLogEntry entry) {
        return entryInstant(entry).isAfter(Instant.parse(entry.getReceiveTimestamp()).plus(MAX_AHEAD_OF_RECEIPT));
    }

    private CloudLoggingBucketService.Retention retention(Map<String, CloudLoggingBucketService.Retention> retentions,
            String project, String bucketId) {
        return retentions.computeIfAbsent(project + "/" + bucketId, k -> bucketService.retention(project, bucketId));
    }

    /**
     * The project, folder, organization or billing account a log name belongs to, such as {@code projects/p}: "By
     * default, Cloud Logging routes all log entries to log buckets in the project, folder, or organization where
     * they originate" (https://docs.cloud.google.com/logging/docs/routing/overview). Null for another name.
     */
    private static String owningContainer(String logName) {
        int marker = logName.indexOf("/logs/");
        return marker > 0 && CloudLoggingBucketService.isContainer(logName.substring(0, marker))
                ? logName.substring(0, marker) : null;
    }

    /** The audit logs Cloud Audit Logs writes, named {@code {parent}/logs/cloudaudit.googleapis.com%2F{type}}. */
    static boolean isAuditLog(String logName) {
        String logId = SinkLogEntryFilter.decodedLogId(logName);
        return logId != null && logId.startsWith("cloudaudit.googleapis.com/");
    }

    public List<String> listLogs(String parent) {
        String prefix = parent + "/logs/";
        return entryStore.scan(k -> true).stream()
                .map(StoredLogEntry::getLogName)
                .filter(name -> name.startsWith(prefix))
                .distinct()
                .sorted()
                .collect(Collectors.toList());
    }

    public void deleteLog(String logName) {
        String logId = SinkLogEntryFilter.decodedLogId(logName);
        if (logId != null && CloudLoggingSinkService.REQUIRED_LOG_IDS.contains(logId)) {
            // logs.delete "Deletes all the log entries in a log for the global _Default Log Bucket"; these logs
            // are routed to the _Required bucket, whose entries cannot be deleted.
            throw GcpException.invalidArgument("Log entries in the _Required bucket cannot be deleted: " + logName);
        }
        List<StoredLogEntry> entries = entryStore.scan(k -> true).stream()
                .filter(e -> logName.equals(e.getLogName()))
                .collect(Collectors.toList());
        if (entries.isEmpty()) {
            throw GcpException.notFound("Log not found: " + logName);
        }
        entries.forEach(e -> entryStore.delete(key(e)));
        LOG.debugf("deleteLog removed %d entries for %s", entries.size(), logName);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private String canonical(String resource) {
        return projects == null ? resource : projects.canonicalResourceName(resource);
    }

    private static String key(StoredLogEntry entry) {
        return entry.getLogName() + "#" + entry.getSequence();
    }

    private static Instant entryInstant(StoredLogEntry entry) {
        try {
            return Instant.parse(entry.getTimestamp());
        } catch (Exception e) {
            return Instant.EPOCH;
        }
    }

    private static Map<String, String> mergeLabels(Map<String, String> defaults, Map<String, String> entryLabels) {
        if ((defaults == null || defaults.isEmpty()) && (entryLabels == null || entryLabels.isEmpty())) {
            return entryLabels;
        }
        Map<String, String> merged = new LinkedHashMap<>();
        if (defaults != null) {
            merged.putAll(defaults);
        }
        if (entryLabels != null) {
            merged.putAll(entryLabels); // entry labels win over request defaults
        }
        return merged;
    }

    private static String blankToNull(String s) {
        return (s == null || s.isBlank()) ? null : s;
    }
}
