package io.mosip.certify.core.dto;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;

// The issuer metadata is serialized from this DTO. OpenID4VCI 1.0 (12.2.3) display entries carry only
// the members that are set: "background_image": null fails the metadata schema (object expected).
@JsonInclude(JsonInclude.Include.NON_NULL)
@Data
public class MetaDataDisplayDTO {
    private Logo logo;
    private String name;
    private String locale;

    @JsonProperty("text_color")
    private String textColor;

    @JsonProperty("background_color")
    private String backgroundColor;

    @JsonProperty("background_image")
    private BackgroundImage backgroundImage;

    @JsonInclude(JsonInclude.Include.NON_NULL)
    @Data
    public static class Logo {
        // OpenID4VCI 1.0 names this field "uri". Configurations stored before that rename carry "url";
        // accepting it here lets those rows load and be advertised under the spec name.
        @JsonAlias("url")
        private String uri;

        @JsonProperty("alt_text")
        private String altText;
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    @Data
    public static class BackgroundImage {
        private String uri;
    }
}
