package io.mosip.certify.core.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Data;
import java.util.List;

// OpenID4VCI 1.0 (12.2.4): credential_metadata members are omitted when unset, never sent as null.
@JsonInclude(JsonInclude.Include.NON_NULL)
@Data
public class CredentialMetadataDTO {

    private List<MetaDataDisplayDTO> display;

    private List<Claims> claims;

    @JsonInclude(JsonInclude.Include.NON_NULL)
    @Data
    public static class Claims {

        private List<String> path;

        @JsonInclude(JsonInclude.Include.NON_DEFAULT)
        private boolean mandatory;

        private List<ClaimsDisplayFieldsConfigDTO.Display> display;

    }
}

