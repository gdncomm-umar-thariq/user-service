package com.example.user_service.dto;

import com.example.user_service.entity.User;

public record UserResponse(Long id, String email, String fullName) {

    public static UserResponse from(User user) {
        return new UserResponse(user.getId(), user.getEmail(), user.getFullName());
    }
}