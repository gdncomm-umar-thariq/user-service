package com.example.user_service.google;

import com.example.user_service.exception.InvalidGoogleTokenException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.Set;

/**
 * Checks the token that the "Sign in with Google" button gives to our page.
 * Not to be confused with our own login token, which JwtConfig checks.
 */
@Component
public class GoogleTokenVerifier {

    /** Google's public keys. Spring downloads them when needed and remembers them. */
    private static final String GOOGLE_KEYS = "https://www.googleapis.com/oauth2/v3/certs";
    private static final Set<String> GOOGLE_ISSUERS = Set.of("accounts.google.com", "https://accounts.google.com");

    private final NimbusJwtDecoder decoder;

    public GoogleTokenVerifier(@Value("${google.client-id}") String clientId) {
        decoder = NimbusJwtDecoder.withJwkSetUri(GOOGLE_KEYS).build(); // checks the signature
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                // Not expired
                new JwtTimestampValidator(),
                // Made by Google
                new JwtClaimValidator<Object>("iss",
                        issuer -> issuer != null && GOOGLE_ISSUERS.contains(issuer.toString())),
                // Made for our app, not for some other website
                new JwtClaimValidator<Collection<String>>("aud",
                        audience -> audience != null && audience.contains(clientId))));
    }

    /** Returns who signed in, or throws a 401 if the token is not good. */
    public GoogleUser verify(String googleToken) {
        Jwt jwt;
        try {
            jwt = decoder.decode(googleToken);
        } catch (BadJwtException e) {
            throw new InvalidGoogleTokenException();
        }

        String email = jwt.getClaimAsString("email");
        if (email == null || !Boolean.TRUE.equals(jwt.getClaimAsBoolean("email_verified"))) {
            throw new InvalidGoogleTokenException();
        }
        String name = jwt.getClaimAsString("name");
        return new GoogleUser(jwt.getSubject(), email, name == null || name.isBlank() ? email : name);
    }
}
