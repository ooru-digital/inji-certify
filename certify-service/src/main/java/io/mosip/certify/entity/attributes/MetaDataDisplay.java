package io.mosip.certify.entity.attributes;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;

// OpenID4VCI 1.0 (12.2.4) display entries carry only the members that are set: a null such as
// "background_image": null fails the issuer metadata schema (object expected).
@JsonInclude(JsonInclude.Include.NON_NULL)
@Data
@NoArgsConstructor
@AllArgsConstructor
public class MetaDataDisplay implements Serializable {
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
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Logo implements Serializable {
        // OpenID4VCI 1.0 names this field "uri". Configurations stored before that rename carry "url";
        // accepting it here lets those rows load and be advertised under the spec name.
        @JsonAlias("url")
        private String uri;

        @JsonProperty("alt_text")
        private String altText;
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    @Data
    @AllArgsConstructor
    @NoArgsConstructor
    public static class BackgroundImage {
        private String uri;
    }
}