import { JwtPayload } from 'jsonwebtoken';
import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { UserRepository } from '@db/repositories';

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
    private readonly userRepository: UserRepository,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const authorization = request.headers.authorization;

    // ── 1. Header present? ────────────────────────────────────────────
    if (!authorization)
      throw new UnauthorizedException('Authorization token is missing');

    // ── 2. Must be "Bearer <token>" ───────────────────────────────────
    const tokenArray = authorization.split(' ');
    if (tokenArray.length !== 2)
      throw new UnauthorizedException('Invalid authorization token format');

    const [prefix, token] = tokenArray;

    if (!prefix || !token)
      throw new UnauthorizedException('Invalid authorization token format');

    if (prefix.toLowerCase() !== 'bearer')
      throw new UnauthorizedException('Invalid token prefix');

    // ── 3. Decode WITHOUT verifying to read the role ──────────────────
    const decoded = this.jwtService.decode(token) as JwtPayload | null;

    if (!decoded || !decoded['role'])
      throw new UnauthorizedException('Invalid token payload');

    // ── 4. Pick the correct secret based on role ──────────────────────
    const role = (decoded['role'] as string).toLowerCase();
    let secret: string;

    if (role === 'patient') {
      secret = this.configService.get<string>('PATIENT_ACCESS_JWT_SECRET')!;
    } else if (role === 'doctor') {
      secret = this.configService.get<string>('DOCTOR_ACCESS_JWT_SECRET')!;
    } else {
      throw new UnauthorizedException('Unknown role in token');
    }

    // ── 5. NOW verify with the correct secret ─────────────────────────
    let payload: JwtPayload;
    try {
      payload = this.jwtService.verify(token, { secret });
    } catch {
      throw new UnauthorizedException('Invalid or expired token');
    }

    // ── 6. Payload must have _id ──────────────────────────────────────
    if (!payload._id)
      throw new UnauthorizedException('Invalid token payload');

    // ── 7. User must still exist in DB ────────────────────────────────
    const user = await this.userRepository.findById(payload._id);
    if (!user) throw new UnauthorizedException('User does not exist');

    // ── 8. Attach to request for controllers ──────────────────────────
    request.user = payload;

    return true;
  }
}