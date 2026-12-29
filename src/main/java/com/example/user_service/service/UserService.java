package com.example.user_service.service;

import com.example.user_service.dto.LoginRequest;
import com.example.user_service.dto.RegisterRequest;
import com.example.user_service.dto.TokenResponse;
import com.example.user_service.dto.UserResponse;
import com.example.user_service.entity.AuthProvider;
import com.example.user_service.entity.User;
import com.example.user_service.exception.EmailAlreadyUsedException;
import com.example.user_service.exception.InvalidCredentialsException;
import com.example.user_service.google.GoogleTokenVerifier;
import com.example.user_service.google.GoogleUser;
import com.example.user_service.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;
    private final GoogleTokenVerifier googleTokenVerifier;

    public UserService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       TokenService tokenService,
                       GoogleTokenVerifier googleTokenVerifier) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
        this.googleTokenVerifier = googleTokenVerifier;
    }

    @Transactional
    public UserResponse register(RegisterRequest request) {
        String email = request.email().trim().toLowerCase();

        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyUsedException(email);
        }

        User user = new User();
        user.setEmail(email);
        user.setFullName(request.fullName().trim());
        user.setAuthProvider(AuthProvider.LOCAL);
        user.setPasswordHash(passwordEncoder.encode(request.password()));

        User saved = userRepository.save(user);
        return UserResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public TokenResponse login(LoginRequest request) {
        String email = request.email().trim().toLowerCase();

        // 1. Find the user by email
        User user = userRepository.findByEmail(email)
                .orElseThrow(InvalidCredentialsException::new);

        // 2. Check the password against the saved hash (Google users have no hash)
        if (user.getPasswordHash() == null
                || !passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException();
        }

        // 3. Make the token
        return tokenFor(user);
    }

    /** Sign-up and login in one: a new Google user gets an account, a known one just logs in. */
    @Transactional
    public TokenResponse loginWithGoogle(String googleToken) {
        // 1. Ask Google's token who this is
        GoogleUser googleUser = googleTokenVerifier.verify(googleToken);

        // 2. Find the user by Google's id, or create one
        User user = userRepository
                .findByAuthProviderAndProviderUserId(AuthProvider.GOOGLE, googleUser.id())
                .orElseGet(() -> createGoogleUser(googleUser));

        // 3. Make our own token, the same kind as a password login
        return tokenFor(user);
    }

    private User createGoogleUser(GoogleUser googleUser) {
        String email = googleUser.email().trim().toLowerCase();

        // Never join it to a password account: we don't know that the same person made that one
        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyUsedException(email);
        }

        User user = new User();
        user.setEmail(email);
        user.setFullName(googleUser.name());
        user.setAuthProvider(AuthProvider.GOOGLE);
        user.setProviderUserId(googleUser.id());
        user.setEmailVerified(true); // Google checked it
        return userRepository.save(user);
    }

    private TokenResponse tokenFor(User user) {
        String token = tokenService.createToken(user);
        return new TokenResponse(token, "Bearer", tokenService.expiresInSeconds());
    }

    @Transactional(readOnly = true)
    public UserResponse getById(Long id) {
        return userRepository.findById(id)
                .map(UserResponse::from)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found"));
    }
}