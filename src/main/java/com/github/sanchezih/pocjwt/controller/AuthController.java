package com.github.sanchezih.pocjwt.controller;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.github.sanchezih.pocjwt.dto.request.LoginRequest;
import com.github.sanchezih.pocjwt.dto.request.RegisterRequest;
import com.github.sanchezih.pocjwt.dto.response.AuthResponse;
import com.github.sanchezih.pocjwt.security.AuthService;

import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

	private final AuthService authService;

	/*----------------------------------------------------------------------------*/

	@PostMapping("/register")
	public ResponseEntity<?> register(@RequestBody RegisterRequest request) {

		// Se llama al servicio de autenticacion para registrar al usuario
		AuthResponse authResponse = authService.register(request);

		// Se devuelve la respuesta con el estado OK (200) y los detalles del usuario
		// registrado
		return new ResponseEntity<>(authResponse, HttpStatus.OK);
	}

	@PostMapping("/login")
	public ResponseEntity<?> login(@RequestBody LoginRequest request) {

		// Se llama al servicio de autenticacion para autenticar al usuario
		AuthResponse authResponse = authService.login(request);

		// Se devuelve la respuesta con el estado OK (200) y los detalles del token de
		// autenticacion
		return new ResponseEntity<>(authResponse, HttpStatus.OK);
	}

	@PostMapping("/refresh")
	public ResponseEntity<?> refresh(HttpServletRequest request) throws RuntimeException{

		final String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);

		if (authHeader == null || !authHeader.startsWith("Bearer ")) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
		}

		String refreshToken = authHeader.substring(7);

		AuthResponse response = authService.refresh(refreshToken);

		return new ResponseEntity<>(response, HttpStatus.OK);
	}

}
