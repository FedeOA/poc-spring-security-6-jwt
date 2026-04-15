package com.github.sanchezih.pocjwt.security;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.github.sanchezih.pocjwt.dto.request.LoginRequest;
import com.github.sanchezih.pocjwt.dto.request.RegisterRequest;
import com.github.sanchezih.pocjwt.dto.response.AuthResponse;
import com.github.sanchezih.pocjwt.entity.Role;
import com.github.sanchezih.pocjwt.entity.User;
import com.github.sanchezih.pocjwt.repository.UserRepository;

import lombok.RequiredArgsConstructor;

/**
 * Servicio que maneja el registro y login de usuarios, asi como la generacion
 * de tokens JWT para autenticacion.
 */
@Service
@RequiredArgsConstructor
public class AuthService {

	private final UserRepository userRepository;
	private final JwtService jwtService;
	private final PasswordEncoder passwordEncoder;
	private final AuthenticationManager authenticationManager;

	/*----------------------------------------------------------------------------*/

	/**
	 * Metodo que maneja el registro de un nuevo usuario.
	 * 
	 * @param request Contiene los datos del usuario a registrar.
	 * @return Un objeto AuthResponse que contiene el token JWT del usuario
	 *         registrado.
	 */
	public AuthResponse register(RegisterRequest request) {

		// Creacion del usuario con los datos proporcionados en el request
		User user = User.builder() //
				.username(request.getUsername()) //
				.password(passwordEncoder.encode(request.getPassword())) //
				.firstname(request.getFirstname()) //
				.lastname(request.getLastname()) //
				.country(request.getCountry()) //
				.role(request.getRole() != null ? request.getRole() : Role.USER).build();

		// Se guarda el usuario en la base de datos
		userRepository.save(user);

		// Se genera el token para el usuario registrado y se retorna en el AuthResponse
		String accessToken = jwtService.getToken(user);
		String refreshToken = jwtService.getRefreshToken(user);

		AuthResponse authResponse = AuthResponse.builder() //
				.accessToken(accessToken) //
				.refreshToken(refreshToken) //
				.build();

		return authResponse;
	}

	/**
	 * 
	 * @param request
	 * @return
	 */
	public AuthResponse login(LoginRequest request) {
		authenticationManager
				.authenticate(new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));
		UserDetails user = userRepository.findByUsername(request.getUsername()).orElseThrow();

		String accessToken = jwtService.getToken(user);
		String refreshToken = jwtService.getRefreshToken(user);

		AuthResponse authResponse = AuthResponse.builder() //
				.accessToken(accessToken) //
				.refreshToken(refreshToken) //
				.build();

		return authResponse; // Se retorna la respuesta con el token JWT
	}

	/**
	 * 
	 * @param refreshToken
	 * @return
	 */
	public AuthResponse refresh(String refreshToken) {

		String username = jwtService.getUsernameFromToken(refreshToken);

		UserDetails user = userRepository.findByUsername(username).orElseThrow();

		// Se valida que efectivamente sea refresh token
		if (!"refresh".equals(jwtService.getTokenType(refreshToken))) {
			throw new RuntimeException("Token no es refresh");
		}

		if (!jwtService.isTokenValid(refreshToken, user)) {
			throw new RuntimeException("Refresh token invalido");
		}

		String newAccessToken = jwtService.getToken(user);

		AuthResponse authResponse = AuthResponse.builder() //
				.accessToken(newAccessToken) //
				.refreshToken(refreshToken) //
				.build();

		return authResponse;
	}

}
