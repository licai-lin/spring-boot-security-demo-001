// A package groups related Java classes. The full name of a class includes its package name.
package com.example.spring_security_demo.config;

// Imports let Java code refer to classes and interfaces by their short names.
// An interface describes what methods an object provides. These types come from Spring libraries.
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

// This interface comes from our app. A repository provides methods for accessing stored data.
import com.example.spring_security_demo.repository.UserRepository;

// An annotation (a label starting with @) gives tools or frameworks information about code.
// Spring Boot scans the app's packages at startup and finds this class through @Configuration.
// This class sets up the objects used for authentication, which verifies a user's identity.
@Configuration
public class ApplicationConfiguration {

    // A field stores data on an object. 'private' limits direct access to this
    // class,
    // and 'final' means the field can be assigned only once.
    private final UserRepository userRepository;

    // A constructor initializes a new object. Spring uses this class's only
    // constructor and
    // supplies the database-backed UserRepository that Spring Data creates for the
    // interface.
    // This is dependency injection. If Spring cannot supply the repository, startup
    // fails.
    public ApplicationConfiguration(UserRepository userRepository) {
        // 'this' refers to the current object. Its field now points to the supplied
        // repository.
        this.userRepository = userRepository;
    }

    // A bean is an object managed by Spring. @Bean tells Spring to call the method,
    // keep
    // the returned object, and supply it to other code that needs it.
    // UserDetailsService is the interface Spring Security calls to load account
    // details.
    @Bean
    UserDetailsService userDetailsService() {
        // A lambda (written with ->) defines a function. Java uses it as the
        // implementation
        // of the interface's one required method. The lookup waits until that method is
        // called.
        // return (username) -> {
        // // Spring Security calls the login identifier 'username'. This app passes an
        // email.
        // // Spring Data uses the method name findByEmail to look up the account in the
        // database.
        // // The result is an Optional, a container that holds either one user or no
        // value.
        // // If a User is present, orElseThrow returns it and skips the second lambda.
        // // User implements UserDetails, the interface Spring uses to read account
        // data such as
        // // whether the account is enabled.
        // // If empty, orElseThrow calls the lambda to create and throw
        // UsernameNotFoundException.
        // // An exception signals an error to the caller. A database error also reaches
        // the caller.
        // return userRepository.findByEmail(username)
        // .orElseThrow(() -> new UsernameNotFoundException("User not found"));
        // };

        return new UserDetailsService() {
            @Override
            public UserDetails loadUserByUsername(String username) {
                return userRepository.findByEmail(username)
                        .orElseThrow(() -> new UsernameNotFoundException("User not found"));
            }
        };

    }

    // BCrypt turns a password into a one-way hash, a value that can be stored and
    // checked later.
    // This creates the encoder. At signup it hashes the password with a random
    // value called a
    // salt. At login it uses the salt in the stored hash to check the submitted
    // password.
    @Bean
    BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // The AuthenticationManager receives login attempts and delegates them to
    // authentication
    // providers, objects that handle particular types of checks. It skips providers
    // that
    // cannot handle the attempt and returns a successful result or reports a
    // failure.
    // Spring supplies AuthenticationConfiguration, its own setup object, as the
    // argument.
    @Bean
    AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        // Ask Spring Security to build or reuse its manager. If the manager still needs
        // a
        // provider, Spring can pick up the provider bean below. 'throws Exception'
        // declares
        // that a setup error can reach Spring. A bean creation failure can prevent
        // startup.
        return configuration.getAuthenticationManager();
    }

    // Spring matches these arguments to existing beans by type. The BCrypt encoder
    // implements the PasswordEncoder interface, so it can fill that parameter.
    @Bean
    AuthenticationProvider authenticationProvider(UserDetailsService userDetailsService,
            PasswordEncoder passwordEncoder) {
        // DAO means data access object. This provider loads the account through the
        // service
        // passed to its constructor and checks the account status and submitted
        // password.
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider(userDetailsService);
        // Give the provider the same encoder used at signup so it can check the stored
        // hash.
        authProvider.setPasswordEncoder(passwordEncoder);
        // Spring registers the configured provider. It can report a successful login
        // when
        // the checks pass, or report a failure such as a wrong password or disabled
        // account.
        return authProvider;
    }

}
