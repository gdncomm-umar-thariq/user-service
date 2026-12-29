package com.example.user_service.dto;

import jakarta.validation.constraints.NotBlank;

/** credential is the token that Google's button gives to our page. */
public record GoogleLoginRequest(@NotBlank String credential) {}
