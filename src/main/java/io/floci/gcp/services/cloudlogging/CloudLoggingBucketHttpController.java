package io.floci.gcp.services.cloudlogging;

import com.google.logging.v2.LogBucket;
import com.google.protobuf.FieldMask;
import com.google.protobuf.util.FieldMaskUtil;
import io.floci.gcp.core.common.ProtoJson;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

/**
 * Logging v2 REST {@code projects.locations.buckets}: list, get, patch and delete. Its route names {@code projects}
 * literally, as the other routes under {@code /v2/projects/{project}/locations/{location}} do, which a route with a
 * parent type template would lose to; {@link CloudLoggingParentBucketHttpController} serves the other parents.
 */
@Path("/v2/projects/{parentId}/locations/{location}/buckets")
@ApplicationScoped
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class CloudLoggingBucketHttpController {

    private final CloudLoggingBucketService service;

    CloudLoggingBucketHttpController() {
        this.service = null;
    }

    @Inject
    public CloudLoggingBucketHttpController(CloudLoggingBucketService service) {
        this.service = service;
    }

    @GET
    public Response listBuckets(@Context UriInfo uri, @PathParam("parentId") String parentId,
            @PathParam("location") String location, @QueryParam("pageSize") @DefaultValue("0") int pageSize,
            @QueryParam("pageToken") String pageToken) {
        return json(ProtoJson.print(service.listBuckets(parent(uri, parentId, location), pageSize, pageToken)));
    }

    @GET
    @Path("/{bucketId}")
    public Response getBucket(@Context UriInfo uri, @PathParam("parentId") String parentId,
            @PathParam("location") String location, @PathParam("bucketId") String bucketId) {
        String name = parent(uri, parentId, location) + "/buckets/" + bucketId;
        return json(ProtoJson.print(service.getBucket(name)));
    }

    @PATCH
    @Path("/{bucketId}")
    public Response updateBucket(@Context UriInfo uri, @PathParam("parentId") String parentId,
            @PathParam("location") String location, @PathParam("bucketId") String bucketId,
            @QueryParam("updateMask") String updateMask, String body) {
        // REST masks are lowerCamelCase; the service compares proto field names.
        FieldMask mask = FieldMaskUtil.fromJsonString(updateMask == null ? "" : updateMask);
        LogBucket bucket = ProtoJson.merge(body, LogBucket.newBuilder()).build();
        String name = parent(uri, parentId, location) + "/buckets/" + bucketId;
        return json(ProtoJson.print(service.updateBucket(name, bucket, mask)));
    }

    @DELETE
    @Path("/{bucketId}")
    @Consumes(MediaType.WILDCARD)
    public Response deleteBucket(@Context UriInfo uri, @PathParam("parentId") String parentId,
            @PathParam("location") String location, @PathParam("bucketId") String bucketId) {
        service.deleteBucket(parent(uri, parentId, location) + "/buckets/" + bucketId);
        return json("{}");
    }

    private static String parent(UriInfo uri, String parentId, String location) {
        String parentType = uri.getPathParameters().getFirst("parentType");
        return (parentType == null ? "projects" : parentType) + "/" + parentId + "/locations/" + location;
    }

    private static Response json(String body) {
        return Response.ok(body, MediaType.APPLICATION_JSON).build();
    }
}
