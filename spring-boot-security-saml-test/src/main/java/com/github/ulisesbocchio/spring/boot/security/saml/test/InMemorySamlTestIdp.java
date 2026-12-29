package com.github.ulisesbocchio.spring.boot.security.saml.test;

import net.shibboleth.shared.xml.SerializeSupport;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.schema.impl.XSStringBuilder;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.AttributeValue;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.AuthnContext;
import org.opensaml.saml.saml2.core.AuthnContextClassRef;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.EncryptedAssertion;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.saml.saml2.encryption.Encrypter;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.encryption.support.DataEncryptionParameters;
import org.opensaml.xmlsec.encryption.support.EncryptionConstants;
import org.opensaml.xmlsec.encryption.support.KeyEncryptionParameters;
import org.opensaml.xmlsec.keyinfo.KeyInfoGenerator;
import org.opensaml.xmlsec.keyinfo.impl.X509KeyInfoGeneratorFactory;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.Signer;
import org.springframework.security.saml2.core.OpenSamlInitializationService;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.w3c.dom.Element;

import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Pure-Java in-process OpenSAML 5 Test Identity Provider (IdP) for end-to-end SAML 2.0
 * integration testing without external IdP infrastructure or committed private keys.
 * <p>
 * Generates ephemeral signing credentials, builds matching {@link RelyingPartyRegistration}
 * definitions, emits IdP metadata XML, and issues cryptographically signed (and optionally
 * XML-encrypted) SAML 2.0 {@link Response} payloads ready to POST to Spring Security's ACS endpoint.
 *
 * @author Ulises Bocchio
 */
public final class InMemorySamlTestIdp {

    static {
        OpenSamlInitializationService.initialize();
    }

    private final String entityId;
    private final String singleSignOnLocation;
    private final String singleLogoutLocation;
    private final SamlTestCredentials credentials;

    public InMemorySamlTestIdp(
            String entityId,
            String singleSignOnLocation,
            String singleLogoutLocation,
            SamlTestCredentials credentials) {
        this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
        this.singleSignOnLocation = Objects.requireNonNull(singleSignOnLocation, "singleSignOnLocation must not be null");
        this.singleLogoutLocation = Objects.requireNonNull(singleLogoutLocation, "singleLogoutLocation must not be null");
        this.credentials = Objects.requireNonNull(credentials, "credentials must not be null");
    }

    /**
     * Create a Test IdP backed by a fresh ephemeral RSA-2048 keypair and self-signed certificate.
     */
    public static InMemorySamlTestIdp create(String entityId) {
        return new InMemorySamlTestIdp(
                entityId,
                entityId + "/sso",
                entityId + "/slo",
                SamlTestCredentials.generateRsa("CN=in-memory-test-idp")
        );
    }

    /**
     * Create a Test IdP backed by a fresh ephemeral EC P-256 keypair and self-signed certificate.
     */
    public static InMemorySamlTestIdp createEc(String entityId) {
        return new InMemorySamlTestIdp(
                entityId,
                entityId + "/sso",
                entityId + "/slo",
                SamlTestCredentials.generateEc("CN=in-memory-ec-test-idp")
        );
    }

    public String entityId() {
        return entityId;
    }

    public SamlTestCredentials credentials() {
        return credentials;
    }

    /**
     * Build a {@link RelyingPartyRegistration} pointing at this Test IdP using the supplied SP
     * credentials.
     */
    public RelyingPartyRegistration relyingPartyRegistration(
            String registrationId,
            SamlTestCredentials spCredentials) {
        return RelyingPartyRegistration.withRegistrationId(registrationId)
                .entityId("{baseUrl}/saml2/service-provider-metadata/{registrationId}")
                .assertionConsumerServiceLocation("{baseUrl}/login/saml2/sso/{registrationId}")
                .singleLogoutServiceLocation("{baseUrl}/logout/saml2/slo")
                .signingX509Credentials(c -> c.add(spCredentials.signingCredential()))
                .decryptionX509Credentials(c -> c.add(spCredentials.decryptionCredential()))
                .assertingPartyMetadata(party -> party
                        .entityId(entityId)
                        .singleSignOnServiceLocation(singleSignOnLocation)
                        .singleSignOnServiceBinding(Saml2MessageBinding.POST)
                        .singleLogoutServiceLocation(singleLogoutLocation)
                        .singleLogoutServiceBinding(Saml2MessageBinding.POST)
                        .verificationX509Credentials(c -> c.add(credentials.verificationCredential()))
                        .wantAuthnRequestsSigned(false)
                )
                .build();
    }

    /**
     * Generate minimal SAML 2.0 IdP {@code EntityDescriptor} XML containing this IdP's signing
     * certificate and SSO/SLO endpoints.
     */
    public String metadataXml() {
        try {
            String certBase64 = Base64.getEncoder().encodeToString(credentials.certificate().getEncoded());
            return """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                                         xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                                         entityID="%s">
                      <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                        <md:KeyDescriptor use="signing">
                          <ds:KeyInfo>
                            <ds:X509Data>
                              <ds:X509Certificate>%s</ds:X509Certificate>
                            </ds:X509Data>
                          </ds:KeyInfo>
                        </md:KeyDescriptor>
                        <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s"/>
                        <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s"/>
                      </md:IDPSSODescriptor>
                    </md:EntityDescriptor>
                    """.formatted(entityId, certBase64, singleLogoutLocation, singleSignOnLocation);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate Test IdP metadata XML", ex);
        }
    }

    /**
     * Start building a signed (and optionally encrypted) SAML 2.0 {@link Response}.
     */
    public ResponseBuilder responseBuilder() {
        return new ResponseBuilder(this);
    }

    /**
     * Fluent builder for SAML 2.0 Responses signed by {@link InMemorySamlTestIdp}.
     */
    public static final class ResponseBuilder {

        private final InMemorySamlTestIdp idp;
        private String nameId = "user@example.org";
        private String audience;
        private String destination;
        private String inResponseTo;
        private String sessionIndex = "session-" + UUID.randomUUID();
        private final Map<String, List<String>> attributes = new LinkedHashMap<>();
        private boolean signResponse = true;
        private boolean signAssertion = true;
        private X509Certificate encryptAssertionFor;
        private Instant issueInstant = Instant.now();
        private Duration validity = Duration.ofMinutes(5);

        private ResponseBuilder(InMemorySamlTestIdp idp) {
            this.idp = idp;
        }

        public ResponseBuilder nameId(String nameId) {
            this.nameId = Objects.requireNonNull(nameId, "nameId must not be null");
            return this;
        }

        public ResponseBuilder audience(String audience) {
            this.audience = audience;
            return this;
        }

        public ResponseBuilder destination(String destination) {
            this.destination = destination;
            return this;
        }

        public ResponseBuilder inResponseTo(String inResponseTo) {
            this.inResponseTo = inResponseTo;
            return this;
        }

        public ResponseBuilder sessionIndex(String sessionIndex) {
            this.sessionIndex = sessionIndex;
            return this;
        }

        public ResponseBuilder attribute(String name, String... values) {
            this.attributes.put(name, List.of(values));
            return this;
        }

        public ResponseBuilder attributes(Map<String, List<String>> attributes) {
            if (attributes != null) {
                this.attributes.putAll(attributes);
            }
            return this;
        }

        public ResponseBuilder signResponse(boolean signResponse) {
            this.signResponse = signResponse;
            return this;
        }

        public ResponseBuilder signAssertion(boolean signAssertion) {
            this.signAssertion = signAssertion;
            return this;
        }

        public ResponseBuilder encryptAssertionFor(X509Certificate spEncryptionCertificate) {
            this.encryptAssertionFor = spEncryptionCertificate;
            return this;
        }

        public ResponseBuilder issueInstant(Instant issueInstant) {
            this.issueInstant = Objects.requireNonNull(issueInstant);
            return this;
        }

        public ResponseBuilder validity(Duration validity) {
            this.validity = Objects.requireNonNull(validity);
            return this;
        }

        /**
         * Build, sign, optionally encrypt, and serialize the SAML 2.0 {@link Response} to XML.
         */
        public String buildXml() {
            try {
                Response response = buildOpenSaml(Response.DEFAULT_ELEMENT_NAME);
                response.setID("_" + UUID.randomUUID());
                response.setVersion(SAMLVersion.VERSION_20);
                response.setIssueInstant(issueInstant);
                response.setDestination(destination);
                if (inResponseTo != null) {
                    response.setInResponseTo(inResponseTo);
                }

                Issuer responseIssuer = buildOpenSaml(Issuer.DEFAULT_ELEMENT_NAME);
                responseIssuer.setValue(idp.entityId);
                response.setIssuer(responseIssuer);

                Status status = buildOpenSaml(Status.DEFAULT_ELEMENT_NAME);
                StatusCode statusCode = buildOpenSaml(StatusCode.DEFAULT_ELEMENT_NAME);
                statusCode.setValue(StatusCode.SUCCESS);
                status.setStatusCode(statusCode);
                response.setStatus(status);

                Assertion assertion = buildAssertion();
                if (signAssertion) {
                    attachSignature(assertion, idp.credentials);
                    marshall(assertion);
                    Signer.signObject(assertion.getSignature());
                }

                if (encryptAssertionFor != null) {
                    EncryptedAssertion encrypted = encryptAssertion(assertion, encryptAssertionFor);
                    response.getEncryptedAssertions().add(encrypted);
                } else {
                    response.getAssertions().add(assertion);
                }

                if (signResponse) {
                    attachSignature(response, idp.credentials);
                }

                Element element = marshall(response);
                if (signResponse) {
                    Signer.signObject(response.getSignature());
                }
                return SerializeSupport.nodeToString(element);
            } catch (Exception ex) {
                throw new IllegalStateException("Failed to build signed SAML 2.0 Response", ex);
            }
        }

        /**
         * Build and Base64-encode the SAML 2.0 {@link Response} ready for the HTTP-POST
         * {@code SAMLResponse} form parameter.
         */
        public String buildBase64() {
            return Base64.getEncoder().encodeToString(buildXml().getBytes(StandardCharsets.UTF_8));
        }

        private Assertion buildAssertion() {
            Assertion assertion = buildOpenSaml(Assertion.DEFAULT_ELEMENT_NAME);
            assertion.setID("_" + UUID.randomUUID());
            assertion.setVersion(SAMLVersion.VERSION_20);
            assertion.setIssueInstant(issueInstant);

            Issuer issuer = buildOpenSaml(Issuer.DEFAULT_ELEMENT_NAME);
            issuer.setValue(idp.entityId);
            assertion.setIssuer(issuer);

            Subject subject = buildOpenSaml(Subject.DEFAULT_ELEMENT_NAME);
            NameID subjectNameId = buildOpenSaml(NameID.DEFAULT_ELEMENT_NAME);
            subjectNameId.setFormat(NameID.UNSPECIFIED);
            subjectNameId.setValue(nameId);
            subject.setNameID(subjectNameId);

            SubjectConfirmation confirmation = buildOpenSaml(SubjectConfirmation.DEFAULT_ELEMENT_NAME);
            confirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
            SubjectConfirmationData confData = buildOpenSaml(SubjectConfirmationData.DEFAULT_ELEMENT_NAME);
            confData.setRecipient(destination);
            confData.setNotOnOrAfter(issueInstant.plus(validity));
            if (inResponseTo != null) {
                confData.setInResponseTo(inResponseTo);
            }
            confirmation.setSubjectConfirmationData(confData);
            subject.getSubjectConfirmations().add(confirmation);
            assertion.setSubject(subject);

            Conditions conditions = buildOpenSaml(Conditions.DEFAULT_ELEMENT_NAME);
            conditions.setNotBefore(issueInstant.minus(Duration.ofMinutes(1)));
            conditions.setNotOnOrAfter(issueInstant.plus(validity));
            if (audience != null) {
                AudienceRestriction restriction = buildOpenSaml(AudienceRestriction.DEFAULT_ELEMENT_NAME);
                Audience aud = buildOpenSaml(Audience.DEFAULT_ELEMENT_NAME);
                aud.setURI(audience);
                restriction.getAudiences().add(aud);
                conditions.getAudienceRestrictions().add(restriction);
            }
            assertion.setConditions(conditions);

            AuthnStatement authnStatement = buildOpenSaml(AuthnStatement.DEFAULT_ELEMENT_NAME);
            authnStatement.setAuthnInstant(issueInstant);
            authnStatement.setSessionIndex(sessionIndex);
            AuthnContext authnContext = buildOpenSaml(AuthnContext.DEFAULT_ELEMENT_NAME);
            AuthnContextClassRef classRef = buildOpenSaml(AuthnContextClassRef.DEFAULT_ELEMENT_NAME);
            classRef.setURI(AuthnContext.PPT_AUTHN_CTX);
            authnContext.setAuthnContextClassRef(classRef);
            authnStatement.setAuthnContext(authnContext);
            assertion.getAuthnStatements().add(authnStatement);

            if (!attributes.isEmpty()) {
                AttributeStatement attrStatement = buildOpenSaml(AttributeStatement.DEFAULT_ELEMENT_NAME);
                XSStringBuilder stringBuilder = (XSStringBuilder) XMLObjectProviderRegistrySupport
                        .getBuilderFactory()
                        .getBuilder(XSString.TYPE_NAME);
                for (Map.Entry<String, List<String>> entry : attributes.entrySet()) {
                    Attribute attr = buildOpenSaml(Attribute.DEFAULT_ELEMENT_NAME);
                    attr.setName(entry.getKey());
                    for (String value : entry.getValue()) {
                        XSString xsVal = stringBuilder.buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
                        xsVal.setValue(value);
                        attr.getAttributeValues().add(xsVal);
                    }
                    attrStatement.getAttributes().add(attr);
                }
                assertion.getAttributeStatements().add(attrStatement);
            }
            return assertion;
        }
    }

    private static EncryptedAssertion encryptAssertion(Assertion assertion, X509Certificate recipientCert) throws Exception {
        BasicX509Credential encCred = new BasicX509Credential(recipientCert);
        DataEncryptionParameters dataParams = new DataEncryptionParameters();
        dataParams.setAlgorithm(EncryptionConstants.ALGO_ID_BLOCKCIPHER_AES256_GCM);

        KeyEncryptionParameters keyParams = new KeyEncryptionParameters();
        keyParams.setEncryptionCredential(encCred);
        keyParams.setAlgorithm(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP);

        Encrypter encrypter = new Encrypter(dataParams, keyParams);
        encrypter.setKeyPlacement(Encrypter.KeyPlacement.INLINE);
        return encrypter.encrypt(assertion);
    }

    private static void attachSignature(org.opensaml.xmlsec.signature.SignableXMLObject signable, SamlTestCredentials creds) throws Exception {
        BasicX509Credential signingCred = new BasicX509Credential(creds.certificate(), creds.privateKey());
        Signature signature = buildOpenSaml(Signature.DEFAULT_ELEMENT_NAME);
        signature.setSigningCredential(signingCred);
        String sigAlg = creds.privateKey() instanceof ECPrivateKey
                ? SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256
                : SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
        signature.setSignatureAlgorithm(sigAlg);
        signature.setCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);

        X509KeyInfoGeneratorFactory keyInfoFactory = new X509KeyInfoGeneratorFactory();
        keyInfoFactory.setEmitEntityCertificate(true);
        KeyInfoGenerator keyInfoGenerator = keyInfoFactory.newInstance();
        signature.setKeyInfo(keyInfoGenerator.generate(signingCred));
        signable.setSignature(signature);
    }

    @SuppressWarnings("unchecked")
    private static <T extends XMLObject> T buildOpenSaml(javax.xml.namespace.QName qName) {
        var builder = XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(qName);
        return (T) Objects.requireNonNull(builder, "No OpenSAML builder for " + qName).buildObject(qName);
    }

    private static Element marshall(XMLObject object) throws Exception {
        Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory()
                .getMarshaller(object);
        return Objects.requireNonNull(marshaller, "No OpenSAML marshaller for " + object.getElementQName())
                .marshall(object);
    }
}
