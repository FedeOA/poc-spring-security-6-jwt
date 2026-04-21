package com.github.sanchezih.pocjwt.entity;

import java.util.Collection;
import java.util.List;

import jakarta.persistence.*;
import lombok.*;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table( //
		name = "user", //
		uniqueConstraints = { @UniqueConstraint(columnNames = { "username" }) } //
)

public class User implements UserDetails {

	private static final long serialVersionUID = 1L;

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Integer id;

	@Column(nullable = false)
	private String username;

	@Column(nullable = false)
	private String lastname;

	private String firstname;

	private String country;

	private String password;

	// Rol asignado al usuario (ADMIN o USER)
	@Enumerated(EnumType.STRING)
	private Role role;

	@OneToMany(mappedBy = "user", fetch = FetchType.LAZY)
	@ToString.Exclude
	private List<RefreshToken> refreshTokens;

	/*----------------------------------------------------------------------------*/

	/**
	 * Metodo declarado en la Interface UserDetails. Retorna la coleccion de
	 * permisos del usuario segun su rol. Spring Security utiliza esta informacion
	 * para aplicar reglas de acceso.
	 */
	@Override
	public Collection<? extends GrantedAuthority> getAuthorities() {
		return List.of(new SimpleGrantedAuthority("ROLE_" + this.role.name()));
	}

}
