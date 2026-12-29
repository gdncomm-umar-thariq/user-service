package com.example.user_service.google;

/** What Google tells us about the person who signed in. id is Google's own user id. */
public record GoogleUser(String id, String email, String name) {
}
