package io.floci.gcp.services.cloudlogging;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Path;

/** Logging v2 REST {@code locations.buckets} of folders, organizations and billing accounts. */
@Path("/v2/{parentType:organizations|folders|billingAccounts}/{parentId}/locations/{location}/buckets")
@ApplicationScoped
public class CloudLoggingParentBucketHttpController extends CloudLoggingBucketHttpController {

    CloudLoggingParentBucketHttpController() {
    }

    @Inject
    public CloudLoggingParentBucketHttpController(CloudLoggingBucketService service) {
        super(service);
    }
}
