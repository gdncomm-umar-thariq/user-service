package com.example.user_service.service;

import com.example.user_service.dto.LoginRequest;
import com.example.user_service.dto.RegisterRequest;
import com.example.user_service.dto.TokenResponse;
import com.example.user_service.dto.UserResponse;
import com.example.user_service.entity.AuthProvider;
import com.example.user_service.entity.User;
import com.example.user_service.exception.EmailAlreadyUsedException;
import com.example.user_service.exception.InvalidCredentialsException;
import com.example.user_service.exception.InvalidGoogleTokenException;
import com.example.user_service.google.GoogleTokenVerifier;
import com.example.user_service.google.GoogleUser;
import com.example.user_service.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Tests sign-up and login on their own: no Spring and no database. */
@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    private static final String EMAIL = "umar@example.com";
    private static final String PASSWORD = "secret123";

    @Mock
    private UserRepository userRepository;
    @Mock
    private TokenService tokenService;
    @Mock
    private GoogleTokenVerifier googleTokenVerifier;

    /** Real BCrypt, not a mock: we want to check real hashes. 4 is its fastest setting. */
    private final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder(4);

    private UserService userService;

    @BeforeEach
    void setUp() {
        userService = new UserService(userRepository, passwordEncoder, tokenService, googleTokenVerifier);
    }

    // ---- register (sign-up) ----

    @Test
    void savesNewUser() {
        givenSaveWorks();

        UserResponse response = userService.register(new RegisterRequest(" Umar@Example.COM ", " Umar ", PASSWORD));

        assertThat(response).isEqualTo(new UserResponse(7L, EMAIL, "Umar"));

        User saved = savedUser();
        assertThat(saved.getEmail()).isEqualTo(EMAIL); // trimmed and lowercase
        assertThat(saved.getAuthProvider()).isEqualTo(AuthProvider.LOCAL);
    }

    @Test
    void savesPasswordOnlyAsHash() {
        givenSaveWorks();

        userService.register(new RegisterRequest(EMAIL, "Umar", PASSWORD));

        String hash = savedUser().getPasswordHash();
        assertThat(hash).doesNotContain(PASSWORD);
        assertThat(passwordEncoder.matches(PASSWORD, hash)).isTrue();
    }

    @Test
    void rejectsEmailThatIsAlreadyUsed() {
        when(userRepository.existsByEmail(EMAIL)).thenReturn(true);

        assertThatThrownBy(() -> userService.register(new RegisterRequest("UMAR@example.com", "Umar", PASSWORD)))
                .isInstanceOf(EmailAlreadyUsedException.class);

        verify(userRepository, never()).save(any(User.class));
    }

    // ---- login ----

    @Test
    void returnsTokenWhenPasswordIsRight() {
        User user = localUser();
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
        when(tokenService.createToken(user)).thenReturn("the-token");
        when(tokenService.expiresInSeconds()).thenReturn(3600L);

        TokenResponse response = userService.login(new LoginRequest("Umar@Example.com", PASSWORD));

        assertThat(response).isEqualTo(new TokenResponse("the-token", "Bearer", 3600));
    }

    @Test
    void rejectsWrongPassword() {
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(localUser()));

        assertLoginRejected(new LoginRequest(EMAIL, "wrong-password"));
    }

    @Test
    void rejectsUnknownEmail() {
        when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        assertLoginRejected(new LoginRequest("nobody@example.com", PASSWORD));
    }

    /** Google users have no password, so they can't log in with one. */
    @Test
    void rejectsPasswordLoginForGoogleUser() {
        User user = localUser();
        user.setAuthProvider(AuthProvider.GOOGLE);
        user.setPasswordHash(null);
        when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));

        assertLoginRejected(new LoginRequest(EMAIL, PASSWORD));
    }

    // ---- loginWithGoogle ----

    @Test
    void createsAccountOnFirstGoogleLogin() {
        givenGoogleSaysItIs(new GoogleUser("google-1", "Umar@Gmail.com", "Umar"));
        givenSaveWorks();
        when(tokenService.createToken(any(User.class))).thenReturn("the-token");

        TokenResponse response = userService.loginWithGoogle("google-token");

        assertThat(response.accessToken()).isEqualTo("the-token");

        User saved = savedUser();
        assertThat(saved.getAuthProvider()).isEqualTo(AuthProvider.GOOGLE);
        assertThat(saved.getProviderUserId()).isEqualTo("google-1");
        assertThat(saved.getEmail()).isEqualTo("umar@gmail.com");
        assertThat(saved.isEmailVerified()).isTrue();
        assertThat(saved.getPasswordHash()).isNull();
    }

    @Test
    void logsInKnownGoogleUserWithoutCreatingAnother() {
        User known = new User();
        givenGoogleSaysItIs(new GoogleUser("google-1", "umar@gmail.com", "Umar"));
        when(userRepository.findByAuthProviderAndProviderUserId(AuthProvider.GOOGLE, "google-1"))
                .thenReturn(Optional.of(known));
        when(tokenService.createToken(known)).thenReturn("the-token");

        assertThat(userService.loginWithGoogle("google-token").accessToken()).isEqualTo("the-token");

        verify(userRepository, never()).save(any(User.class));
    }

    /** The email already has a password account. We must not join the two. */
    @Test
    void rejectsGoogleLoginWhenEmailHasPasswordAccount() {
        givenGoogleSaysItIs(new GoogleUser("google-1", EMAIL, "Umar"));
        when(userRepository.existsByEmail(EMAIL)).thenReturn(true);

        assertThatThrownBy(() -> userService.loginWithGoogle("google-token"))
                .isInstanceOf(EmailAlreadyUsedException.class);

        verify(userRepository, never()).save(any(User.class));
        verifyNoInteractions(tokenService);
    }

    @Test
    void rejectsBadGoogleToken() {
        when(googleTokenVerifier.verify("bad-token")).thenThrow(new InvalidGoogleTokenException());

        assertThatThrownBy(() -> userService.loginWithGoogle("bad-token"))
                .isInstanceOf(InvalidGoogleTokenException.class);

        verifyNoInteractions(userRepository, tokenService);
    }

    // ---- getById (who am I) ----

    @Test
    void findsUserById() {
        when(userRepository.findById(7L)).thenReturn(Optional.of(localUser()));

        assertThat(userService.getById(7L)).isEqualTo(new UserResponse(7L, EMAIL, "Umar"));
    }

    @Test
    void gives404WhenUserDoesNotExist() {
        when(userRepository.findById(99L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.getById(99L))
                .isInstanceOfSatisfying(ResponseStatusException.class,
                        e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND));
    }

    // ---- Helpers ----

    /** The message is always the same, so nobody can find out which emails are registered. */
    private void assertLoginRejected(LoginRequest request) {
        assertThatThrownBy(() -> userService.login(request))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid email or password");

        verifyNoInteractions(tokenService); // no token is made
    }

    private void givenGoogleSaysItIs(GoogleUser googleUser) {
        when(googleTokenVerifier.verify("google-token")).thenReturn(googleUser);
    }

    /** The mock "database" gives the new user an id and returns it, like the real one. */
    private void givenSaveWorks() {
        when(userRepository.save(any(User.class))).thenAnswer(call -> {
            User user = call.getArgument(0);
            user.setId(7L);
            return user;
        });
    }

    private User savedUser() {
        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        return captor.getValue();
    }

    private User localUser() {
        User user = new User();
        user.setId(7L);
        user.setEmail(EMAIL);
        user.setFullName("Umar");
        user.setAuthProvider(AuthProvider.LOCAL);
        user.setPasswordHash(passwordEncoder.encode(PASSWORD));
        return user;
    }
}
