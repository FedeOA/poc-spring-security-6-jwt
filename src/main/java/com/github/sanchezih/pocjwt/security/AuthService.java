package com.github.sanchezih.pocjwt.security;

import com.github.sanchezih.pocjwt.entity.RefreshToken;
import com.github.sanchezih.pocjwt.repository.RefreshTokenRepository;
import jakarta.transaction.Transactional;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.github.sanchezih.pocjwt.dto.request.LoginRequest;
import com.github.sanchezih.pocjwt.dto.request.RegisterRequest;
import com.github.sanchezih.pocjwt.dto.response.AuthResponse;
import com.github.sanchezih.pocjwt.entity.Role;
import com.github.sanchezih.pocjwt.entity.User;
import com.github.sanchezih.pocjwt.repository.UserRepository;

import lombok.RequiredArgsConstructor;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;
/**
 * Servicio que maneja el registro y login de usuarios, asi como la generacion
 * de tokens JWT para autenticacion.
 */
@Service
@RequiredArgsConstructor
public class AuthService {

	private final UserRepository userRepository;
	private final RefreshTokenRepository refreshTokenRepository;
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
	@Transactional
	public AuthResponse login(LoginRequest request) {
		authenticationManager
				.authenticate(new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));
		User user = userRepository.findByUsername(request.getUsername()).orElseThrow();

		invalidatePreviousRefreshTokens(user);

		String accessToken = jwtService.getToken(user);
		String refreshToken = jwtService.getRefreshToken(user);

		persistRefreshToken(refreshToken, user);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
	}

	private void invalidatePreviousRefreshTokens(User user) {
			refreshTokenRepository.revokeAllByUser(user);
	}

	private void persistRefreshToken(String refreshToken, User user) {

		// get expiration from claims
		Date expiration = jwtService.getExpiration(refreshToken);

		// convert to LocalDateTime
		LocalDateTime localDateExpiration = expiration.toInstant()
				.atZone(ZoneId.systemDefault())
				.toLocalDateTime();

		// persist state in db
			RefreshToken toPersist = RefreshToken.builder()
					.token(refreshToken)
					.user(user)
					.revoked(false)
					.expiration(localDateExpiration)
					.build();

			refreshTokenRepository.save(toPersist);
	}

	/**
	 * 
	 * @param refreshToken
	 * @return
	 */

	@Transactional
	public AuthResponse refresh(String refreshToken) {


		// validamos que el token sea valido
		RefreshToken savedToken = refreshTokenRepository
				.findByTokenAndRevokedFalseAndExpirationAfter(refreshToken,LocalDateTime.now())
    			.orElseThrow(() -> new RuntimeException("Token expirado o revocado"));

		// invalidamos el refresh token antiguo
		savedToken.setRevoked(true);

		//obtenemos el usuario relacionado al token
		User user = savedToken.getUser();

		// generamos nuevos tokens
		String newAccessToken = jwtService.getToken(user);
		String newRefreshToken = jwtService.getRefreshToken(user);

		// persistimos el nuevo refresh token
		persistRefreshToken(newRefreshToken,user);

        return AuthResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(newRefreshToken)
                .build();
	}

}
