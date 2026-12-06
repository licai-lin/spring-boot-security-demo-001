// A package groups related Java classes and forms part of this class's full name.
package com.example.spring_security_demo.service;



// Imports let this file use short names for types defined in other packages.
// List is an interface (a set of operations) for an ordered collection.
// ArrayList implements those operations using an array that can grow as needed.
import java.util.ArrayList;
import java.util.List;

import org.springframework.stereotype.Service;

// User is the Java class that represents a user record in the database.
// UserRepository is the interface for reading and writing those records.
import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.repository.UserRepository;

// @Service is an annotation, a label Spring looks for when it scans the app's
// packages. Spring creates and manages an instance so other classes can use it.
@Service
public class UserService {

    // This field stores the repository for use by the service's methods.
    // private limits direct access to this class, and final lets us assign it only once.
    private final UserRepository userRepository;
    
    // A constructor initializes a new instance. Spring sees the single constructor
    // and supplies both arguments from the objects it manages (dependency injection).
    // If Spring cannot supply either argument, app startup can fail.
    // This class never uses emailService, so it sends no email.
    public UserService(UserRepository userRepository, EmailService emailService) {

        // this.userRepository is the field on the current instance. On the right,
        // userRepository is the argument Spring passed in.
        this.userRepository = userRepository;
    }

    // public lets other classes, such as UserController, call this method.
    // List<User> means the method returns an ordered collection of User objects.
    public List<User> allUsers() {
        
        // Start with an empty list for this call. Java infers the element type
        // (User) for the empty angle brackets from the variable on the left.
        List<User> users = new ArrayList<>();

        // Spring Data supplies the repository implementation. findAll() reads all
        // user records and maps the database rows to User objects.
        // forEach calls users.add(user) for each result. users::add is a method
        // reference, which passes that existing method as the action to run.
        // With no records, the action never runs. If reading the database fails,
        // the exception (a Java error report) goes back to the caller instead of a list.
        userRepository.findAll().forEach(users::add);

        // On success, return the collected users. With no records, return the empty list.
        return users;
    }
}
