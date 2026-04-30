import { BadRequestException, ConflictException, Injectable, UnauthorizedException } from '@nestjs/common';
import { RegisterDTO } from './dto/register.dto';
import { AuthFactory } from './factory/auth.factory';
import { DoctorRepository, PatientRepository, UserRepository } from '@db/repositories';
import { PatientEntity } from './entities/patient.entity';
import { TokenPrefix, UserRole } from '@shared/enums';
import { DoctorEntity } from './entities/doctor.entity';
import { LoginDTO } from './dto';
import { compareHash } from '@shared/utils';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import { Types } from 'mongoose';

@Injectable()
export class AuthService {
  constructor(
    private readonly authFactory: AuthFactory,
    private readonly patientRepository: PatientRepository,
    private readonly doctorRepository: DoctorRepository,
    private readonly userRepository: UserRepository,
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
  ) {}

  async register(registerDTO: RegisterDTO) {
    // Check if user already exists
    const userExist = await this.userRepository.findByEmail(registerDTO.email);
    if (userExist) throw new ConflictException('Email already in use');

    // Check if passwords match
    if (registerDTO.password !== registerDTO.confirmPassword) throw new BadRequestException('Passwords do not match');

    // Register user based on role
    if (registerDTO.role.toLowerCase() === UserRole.PATIENT.toLowerCase()) return this.registerPatient(registerDTO);
    else if (registerDTO.role.toLowerCase() === UserRole.DOCTOR.toLowerCase()) return this.registerDoctor(registerDTO);
    else throw new BadRequestException('Invalid role');
  }

  async registerPatient(registerDTO: RegisterDTO) {
  // 1. Build the entity
  const patient: PatientEntity = await this.authFactory.createPatient(registerDTO);

  // 2. ✅ Save FIRST — MongoDB assigns _id here
  const savedUser = await this.patientRepository.create(patient);

  // 3. ✅ Now _id exists — create token with the real database ID
  const token = this.createToken(
    savedUser._id,
    savedUser.email,
    savedUser.name,
    UserRole.PATIENT,
  );

  return { message: 'Patient registered successfully', token };
}

async registerDoctor(registerDTO: RegisterDTO) {
  if (await this.doctorRepository.findOne({ licenseNumber: registerDTO.licenseNumber })) {
    throw new ConflictException('License number already in use');
  }

  // 1. Build the entity
  const doctor: DoctorEntity = await this.authFactory.createDoctor(registerDTO);

  // 2. ✅ Save FIRST — MongoDB assigns _id here
  const savedUser = await this.doctorRepository.create(doctor);

  // 3. ✅ Now _id exists — create token with the real database ID
  const token = this.createToken(
    savedUser._id,
    savedUser.email,
    savedUser.name,
    UserRole.DOCTOR,
  );

  return { message: 'Doctor registered successfully', token };
}

  async login(loginDTO: LoginDTO) {
    // Find user by email
    const user = await this.userRepository.findByEmail(loginDTO.email);
    if (!user) throw new UnauthorizedException('Invalid credentials');

    // Compare user password with hashed password
    if (!(await compareHash(loginDTO.password, user.password))) throw new UnauthorizedException('Invalid credentials');

    // Generate JWT token
    const token = this.createToken(user._id, user.email, user.name, user.role);

    return { message: 'Login successful', token };
  }

  createToken(_id: Types.ObjectId, email: string, name: string, role: UserRole) {
  let secret: string;
  let prefix: string;

  if (role.toLowerCase() === UserRole.PATIENT.toLowerCase()) {
    secret = this.configService.get<string>('PATIENT_ACCESS_JWT_SECRET')!;
    prefix = TokenPrefix.BEARER;
  } else if (role.toLowerCase() === UserRole.DOCTOR.toLowerCase()) {
    secret = this.configService.get<string>('DOCTOR_ACCESS_JWT_SECRET')!;
    prefix = TokenPrefix.BEARER; // ✅ force BEARER so Flutter can strip it
  } else {
    throw new BadRequestException('Invalid role');
  }

  const token = this.jwtService.sign(
    {
      sub: _id.toString(),  // ✅ required by JwtStrategy
      _id: _id.toString(),  // ✅ string, not ObjectId
      email,
      name,
      role,
    },
    {
      secret,
      expiresIn: this.configService.get<string>(
        (role.toLowerCase() === UserRole.PATIENT.toLowerCase()
          ? 'PATIENT_ACCESS_JWT_EXPIRES_IN'
          : 'DOCTOR_ACCESS_JWT_EXPIRES_IN') as any,
      ) ?? '7d',
    } as any,
  );

  return `${prefix} ${token}`;
}
}
