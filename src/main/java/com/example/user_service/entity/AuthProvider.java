package com.example.user_service.entity;

/** How the user signs in. Matches the Postgres enum auth_provider (V1). */
public enum AuthProvider {
    LOCAL,   // email + password
    GOOGLE   // Sign in with Google
}